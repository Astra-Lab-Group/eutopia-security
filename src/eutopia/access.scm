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
  #:use-module (rnrs bytevectors)
  #:use-module (eutopia cordis)
  #:export (component-provides component-version access-service access-effect-body
            access-locality access-read-users access-admit access-load access-can-set?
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

(define allowed-account-keys '(username password enabled display groups))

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

(define (reject reason)
  ;; Never attach the offending record or the reader's input to an error.
  (throw 'access-invalid reason))

(define (unique? xs) (= (length xs) (length (delete-duplicates xs))))
(define (named? x) (and (list? x) (pair? x) (symbol? (car x))))
(define (nonempty? s) (and (string? s) (positive? (string-length s))))

(define (permission? rule)
  (or (equal? rule '(all))
      (and (named? rule) (= 2 (length rule)) (symbol? (cadr rule)))))

(define (verifier password)
  ;; Keep the plain value out of printable account data. Compare all bytes
  ;; of equal-length inputs rather than stopping at the first differing byte.
  (let ((expected (string->utf8 password)))
    (lambda (input)
      (and (string? input)
           (let* ((actual (string->utf8 input)) (n (bytevector-length expected)))
             (and (= n (bytevector-length actual))
                  (let loop ((i 0) (difference 0))
                    (if (= i n) (zero? difference)
                        (loop (+ i 1)
                              (logior difference (logxor (bytevector-u8-ref expected i)
                                                         (bytevector-u8-ref actual i))))))))))))

(define (validated entry groups)
  (unless (and (named? entry) (eq? (car entry) 'account)
               (every (lambda (f) (and (named? f) (= 2 (length f))
                                       (memq (car f) allowed-account-keys))) (cdr entry))
               (unique? (map car (cdr entry))))
    (reject 'account))
  (let* ((username (entry-field entry 'username))
         (password (entry-field entry 'password))
         (enabled (entry-field entry 'enabled))
         (membership (assq 'groups (cdr entry)))
         (names (if membership (cadr membership) '())))
    (unless (and (nonempty? username) (nonempty? password)
                 (assq 'enabled (cdr entry)) (boolean? enabled)
                 (or (not (assq 'display (cdr entry))) (string? (entry-field entry 'display))))
      (reject 'account-fields))
    (unless (and (list? names) (unique? names)
                 (every (lambda (name) (assq name groups)) names))
      (reject 'membership))
    (list (cons 'username username) (cons 'verify (verifier password))
          (cons 'enabled enabled) (cons 'display (entry-field entry 'display))
          (cons 'groups names)
          (cons 'fields (append-map (lambda (name) (assq-ref groups name)) names)))))

(define (read-one port)
  (catch #t
    (lambda ()
      (let ((doc (read port)))
        (unless (eof-object? (read port)) (reject 'extra-data))
        doc))
    (lambda _ (reject 'syntax))))

(define (accounts users groups)
  (unless (and (named? users) (eq? 'users (car users))) (reject 'users))
  (let ((rows (map (lambda (entry) (validated entry groups)) (cdr users))))
    (unless (unique? (map (lambda (row) (assq-ref row 'username)) rows))
      (reject 'duplicate-user))
    rows))

(define (access-read-users text)
  (accounts (call-with-input-string text read-one) '((wheel (all)))))

(define (parse-access doc)
  (unless (and (named? doc) (eq? 'access (car doc)) (= 3 (length doc))
               (every named? (cdr doc)) (assq 'groups (cdr doc)) (assq 'users (cdr doc)))
    (reject 'access))
  (let ((groups (cons '(wheel (all)) (assq-ref (cdr doc) 'groups))))
    (unless (and (every (lambda (g) (and (named? g) (every permission? (cdr g)))) groups)
                 (unique? (map car groups)))
      (reject 'groups))
    (accounts (assq 'users (cdr doc)) groups)))

(define (access-load home)
  (catch 'system-error
    (lambda ()
      (let* ((dir (string-append home "/config.d")) (info (lstat dir)))
        (unless (and (eq? 'directory (stat:type info)) (= (geteuid) (stat:uid info))
                     (= #o700 (stat:perms info))) (reject 'directory))
        (let ((port (open (string-append dir "/access.scm")
                          (logior O_RDONLY O_NOFOLLOW O_NONBLOCK O_CLOEXEC))))
          (dynamic-wind
            (lambda () #t)
            (lambda ()
              (let ((s (stat port)))
                (unless (and (eq? 'regular (stat:type s)) (= (geteuid) (stat:uid s))
                             (memv (stat:perms s) '(#o400 #o600))) (reject 'file))
                (set-port-encoding! port "UTF-8")
                (parse-access (read-one port))))
            (lambda () (close-port port))))))
    (lambda _ (reject 'unavailable))))

;; ---------------------------------------------------------------------------
;; Admission
;; ---------------------------------------------------------------------------

(define (make-outcome kind . args)
  (list 'access-outcome (cons 'kind kind) (cons 'reason (karg args #:reason #f))
        (cons 'user (karg args #:user #f))
        (cons 'groups (karg args #:groups '()))
        (cons 'fields (karg args #:fields '()))))

(define (access-outcome answer)
  (let ((p (assq 'kind (cdr answer))))
    (and p (cdr p))))

(define (access-reason answer)
  (let ((p (assq 'reason (cdr answer))))
    (and p (cdr p))))

(define (access-can-set? answer component field)
  (define (name x) (if (symbol? x) (symbol->string x) x))
  (and (eq? (access-outcome answer) 'admitted)
       (nonempty? (name component)) (nonempty? (name field))
       (not (equal? (name component) "access"))
       (any (lambda (rule)
              (or (equal? rule '(all))
                  (and (equal? (name component) (name (car rule)))
                       (or (eq? '* (cadr rule)) (equal? (name field) (name (cadr rule)))))))
            (assq-ref (cdr answer) 'fields))))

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
         (verify (and account (assq-ref account 'verify))))
    (cond
     ((and account (not enabled))
      (make-outcome 'refused #:reason refusal-reason))
     ((and verify (verify password))
      (make-outcome 'admitted #:user username
                    #:groups (assq-ref account 'groups) #:fields (assq-ref account 'fields)))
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
        (cons 'outcome access-outcome)
        (cons 'load access-load)
        (cons 'can-set? access-can-set?)))

(define (access-effect-body ctx config)
  "The component's effect body. The kernel calls it as `(body instance-ctx config)`."
  (ctx-provide ctx 'eutopia-access (access-service)))
