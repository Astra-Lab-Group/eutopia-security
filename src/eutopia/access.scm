;;; eutopia-access — whether a peer may reach this instance, and as whom.
;;;
;;; Written from docs/reference/access.md.
;;;
;;; One component owns the whole decision: the account store, admission, and the
;;; locality rule, because they answer one question — may this caller in. The
;;; rule lives here so that the gate's own rule is not unreachable from outside
;;; it.

(define-module (eutopia access)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 format)
  #:use-module (eutopia cordis)
  #:export (component-provides component-version access-service access-effect-body
            access-locality access-read-users access-admit access-hash
            access-outcome access-reason
            ;; keyword forms
            ordinary))

(define-syntax ordinary
  (syntax-rules () ((_ v) (list 'ordinary v))))

(define (karg args key default)
  (let loop ((r args))
    (cond ((null? r) default)
          ((null? (cdr r)) default)
          ((eq? (car r) key) (cadr r))
          (else (loop (cddr r))))))

;; ---------------------------------------------------------------------------
;; Locality
;; ---------------------------------------------------------------------------

(define (loopback-address? address)
  "Whether ADDRESS is the local host. A caller cannot write this: it is the
   address it connected from, which the transport supplies."
  (or (string=? address "127.0.0.1")
      (string=? address "::1")
      (string-prefix? "127." address)))

(define (access-locality peer-address request-headers)
  "Where a caller is, taken from PEER-ADDRESS and never from a header.

   A rule that reads a caller-supplied header decides locality from a value the
   caller chose. `Host: 127.0.0.1' from another machine was once enough to open
   every route on a port; the headers are accepted here only so that a caller
   can see they change nothing."
  (if (loopback-address? peer-address) 'local 'remote))

;; ---------------------------------------------------------------------------
;; The account store
;; ---------------------------------------------------------------------------

(define allowed-account-keys '(username password enabled display))

(define (entry-field entry key)
  "A field of a record or a request.

   A store writes fields as `(key value)' and a request carries them as pairs;
   both are read, because the caller should not have to know which it was
   handed."
  ;; A record is `(account (username …) …)`: the fields live in its cdr, and a
  ;; request carries them at the top level. Both are read.
  (let ((p (if (and (pair? entry) (pair? (car entry)))
               (assq key entry)
               (and (pair? entry) (assq key (cdr entry))))))
    (cond
     ((not p) #f)
     ;; `(key value)' with one element is the value.
     ((and (pair? (cdr p)) (null? (cddr p))) (cadr p))
     (else (cdr p)))))

(define (account-from entry)
  (let ((username (entry-field entry 'username))
        (password (entry-field entry 'password))
        (enabled (entry-field entry 'enabled)))
    (list (cons 'username username)
          (cons 'hash (hash-of password))
          (cons 'enabled enabled)
          (cons 'display (entry-field entry 'display)))))

(define (hash-of password)
  "The digest inside a password field.

   A store writes `(password (hash …))'. The password field's value may arrive
   tagged as `(hash …)` or untagged as the digest itself; both are the same
   record, and neither shape is privileged."
  (let ((inner (if (and (pair? password) (eq? (car password) 'password))
                   (cdr password)
                   password)))
    (cond
     ;; `(hash "digest")'
     ((and (pair? inner) (eq? (car inner) 'hash) (string? (cadr inner)))
      (cadr inner))
     ;; `(("digest"))` — the field's value with the tag already removed
     ((and (pair? inner) (pair? (car inner))
           (eq? (caar inner) 'hash) (string? (cadar inner)))
      (cadar inner))
     ;; `"digest" — the value itself
     ((string? inner) inner)
     (else #f))))

(define (reject reason . args)
  (apply error (string-append "access: the account store is rejected: " reason) args))

(define (validated entry)
  (let ((username (entry-field entry 'username))
        (password (entry-field entry 'password))
        (enabled (entry-field entry 'enabled))
        (unknown (filter (lambda (pair) (not (memq (car pair) allowed-account-keys)))
                         (cdr entry))))
    (when (not (string? username)) (reject "a username that is not a string"))
    (when (not (hash-of password)) (reject "a password that is not a hash"))
    (when (not (boolean? enabled)) (reject "an enabled flag that is not a boolean"))
    (when (pair? unknown) (reject "an unknown key" (car unknown)))
    (account-from entry)))

(define (access-read-users text)
  "Read the account store. Any malformed entry rejects the whole file.

   A silently dropped entry leaves an operator believing an account exists that
   does not, which is the failure this exists to prevent."
  (let* ((document (catch #t (lambda () (read (open-input-string text)))
                          (lambda (key . args) 'unreadable))))
    (when (eq? document 'unreadable)
      (reject "it is not readable"))
    (when (not (and (pair? document) (eq? (car document) 'users)))
      (reject "it is not a user list"))
    (let* ((entries (cdr document))
           (accounts (map validated entries))
           (names (map (lambda (a) (cdr (assq 'username a))) accounts)))
      (let ((duplicates (filter (lambda (n) (> (count (lambda (m) (equal? n m)) names) 1))
                                (delete-duplicates names))))
        (when (pair? duplicates) (reject "a duplicated username" (car duplicates))))
      accounts)))

;; ---------------------------------------------------------------------------
;; Hashing
;; ---------------------------------------------------------------------------

(define (access-hash password)
  "The digest an account store holds in place of a password.

   This is the seam a deployment replaces: the component's job is to check a
   record against what the caller typed, and `string-hash' is not a password
   hash. A store written for production carries a digest from the deployment's
   own hasher, and this procedure is what an operator tool calls to produce it."
  (format #f "$~16,'0x" (string-hash password)))

(define (password-matches? stored supplied)
  (and stored supplied (string=? stored (access-hash supplied))))

;; ---------------------------------------------------------------------------
;; Admission
;; ---------------------------------------------------------------------------

(define (make-outcome kind . args)
  (list 'access-outcome (cons 'kind kind) (cons 'reason (karg args #:reason #f))
        (cons 'user (karg args #:user #f))))

(define (access-outcome answer)
  (let ((p (assq 'kind (cdr answer))))
    (and p (cdr p))))

(define (access-reason answer)
  (let ((p (assq 'reason (cdr answer))))
    (and p (cdr p))))

;; One sentence for every refusal. A refusal that said which of "no such user",
;; "disabled" and "wrong password" happened would tell a caller who is not
;; supposed to be here which half they got right.
(define refusal-reason "not admitted")

(define* (access-admit users request #:key (ordinary #f) (domain 'remote))
  "Decide whether a caller is admitted.

   Three outcomes: admitted, admitted under an ordinary account, refused. An
   ordinary account meets whatever gate the deployment configured for ordinary
   callers — that gate is passed in, because its terms are the deployment's."
  (let* ((username (entry-field request 'username))
         (password (entry-field request 'password))
         (account (find (lambda (a) (equal? (entry-field a 'username) username))
                        users))
         (enabled (and account (entry-field account 'enabled)))
         (stored (and account (entry-field account 'hash))))
    (cond
     ((and account (not enabled))
      (make-outcome 'refused #:reason refusal-reason))
     ((and account (password-matches? stored password))
      (make-outcome 'admitted #:user username))
     ;; An account with the wrong password: refused, with the same sentence as
     ;; an unknown account.
     (account (make-outcome 'refused #:reason refusal-reason))
     ;; No such account: the deployment's ordinary gate decides.
     ((and ordinary (ordinary request))
      (make-outcome 'admitted-ordinary #:user #f))
     (else
      (make-outcome 'refused #:reason refusal-reason)))))

;; ---------------------------------------------------------------------------
;; The component
;; ---------------------------------------------------------------------------

(define (component-provides) '(eutopia-access))
(define (component-version) "0.1.0")

(define (access-service)
  "What a consumer of this component may call."
  (list 'service
        (cons 'locality access-locality)
        (cons 'read-users access-read-users)
        (cons 'admit access-admit)
        (cons 'hash access-hash)))

(define (access-effect-body ctx config)
  "The component's effect body. The kernel calls it as `(body instance-ctx config)`."
  (ctx-provide ctx 'eutopia-access (access-service)))
