;;; The security components' contracts, as executable assertions.
;;;
;;; Every assertion is written from a clause of docs/reference/access.md or
;;; docs/reference/keyring.md. Where an assertion and a document disagree, the
;;; document is right and the assertion is the bug.
;;;
;;; These replaced a set that asked only whether a name was bound: `(defined?
;;; 'keyring-resolve)` passes for a procedure that returns nothing. A security
;;; boundary is the last place to accept a check a stub would satisfy.

(use-modules (srfi srfi-1)
             (srfi srfi-13)
             (ice-9 format))

(use-modules (eutopia keyring)
             (eutopia keyring-file)
             (eutopia access))

(define passed 0)
(define failed 0)

(define (check-that name expression)
  (let ((result (catch #t (lambda () expression)
                       (lambda (key . args) (cons 'error (cons key args))))))
    (cond
     ((and result (not (and (pair? result) (eq? (car result) 'error))))
      (set! passed (+ 1 passed))
      (format #t "ok   ~a~%" name))
     (else
      (set! failed (+ 1 failed))
      (format #t "FAIL ~a~%" name)
      (unless (eq? result #f)
        (format #t "     ~a~%" result))))))

;; A store that declares what it can do, per domain.
(define (test-store . declarations)
  (list (cons 'declarations declarations) (cons 'values '())))

(define (test-store-put! store domain name value)
  (let ((cell (assq 'values (cdr store))))
    (set-cdr! cell (cons (cons (cons domain name) value) (cdr cell)))))

;; ===========================================================================
;; keyring.md
;; ===========================================================================

;; "The keyring ... resolves a reference to a value, describes a reference
;;  without exposing it, writes a value, and forgets one."
(check-that "keyring: a reference resolves to its value"
  (let ((store (test-store '(harness read write list))))
    (test-store-put! store 'harness "upstream-token" "s3cret")
    (equal? "s3cret" (keyring-resolve store 'harness "upstream-token"))))

;; "A credential changed in the store reaches the next operation without a
;;  restart and without an edit to configuration."
(check-that "keyring: a changed value reaches the next resolve"
  (let ((store (test-store '(harness read write))))
    (test-store-put! store 'harness "k" "first")
    (let ((before (keyring-resolve store 'harness "k")))
      (test-store-put! store 'harness "k" "second")
      (and (equal? before "first")
           (equal? "second" (keyring-resolve store 'harness "k"))))))

;; "Describing a reference never exposes it ... The full value is never part of
;;  a description."
(check-that "keyring: a description carries no value"
  (let ((store (test-store '(harness read))))
    (test-store-put! store 'harness "k" "the-whole-value")
    (let ((description (keyring-describe store 'harness "k")))
      (and (string? description)
           (not (string-contains description "the-whole-value"))))))

;; "writes a value"
(check-that "keyring: a written value resolves"
  (let ((store (test-store '(harness read write))))
    (keyring-write store 'harness "new" "written")
    (equal? "written" (keyring-resolve store 'harness "new"))))

;; "and forgets one"
(check-that "keyring: a forgotten reference resolves to nothing"
  (let ((store (test-store '(harness read write))))
    (keyring-write store 'harness "gone" "value")
    (keyring-forget store 'harness "gone")
    (not (keyring-resolve store 'harness "gone"))))

;; "this component names the ones it needs. The two are checked against each
;;  other when the composition loads ... fails with both named"
(check-that "keyring: a store that cannot write fails at load, naming it"
  (let ((store (test-store '(harness read))))
    (catch #t
      (lambda () (keyring-open store) #f)
      (lambda (key . args)
        (let ((text (call-with-output-string
                     (lambda (port) (print-exception port #f key args)))))
          (and (string-contains text "write") #t))))))

;; "The declaration is per domain, because the same store may be writable in one
;;  domain and read-only in another."
(check-that "keyring: capability is per domain, not global"
  (let ((store (test-store '(harness read write) '(agent read))))
    (keyring-write store 'harness "ok" "v")
    (catch #t
      (lambda () (keyring-write store 'agent "no" "v") #f)
      (lambda (key . args) #t))))

;; "`keyring` serves the harness domain and nothing else. ... a component that
;;  runs on behalf of a model is refused here, not trusted with a narrower view."
(check-that "keyring: a model-facing domain is refused, not narrowed"
  (let ((store (test-store '(harness read) '(agent read))))
    (catch #t (lambda () (keyring-open store #:domain 'agent) #f)
              (lambda (key . args) #t))))

;; "it has no \"disabled\" configuration"
(check-that "keyring: there is no disabled configuration"
  (let ((m (resolve-module '(eutopia keyring))))
    (and (not (module-variable m 'keyring-enabled?))
         (not (module-variable m 'keyring-disable!)))))

;; ===========================================================================
;; access.md
;; ===========================================================================

;; "A caller writes its own headers; it does not write the address it connected
;;  from. Locality is therefore taken from the transport, never from anything the
;;  request carries."
(check-that "access: locality comes from the peer address, not from a header"
  (let ((headers (list (cons 'host "127.0.0.1")
                       (cons 'x-forwarded-for "127.0.0.1"))))
    (eq? 'remote (access-locality "203.0.113.9" headers))))

(check-that "access: a loopback peer is local whatever it claims"
  (let ((headers (list (cons 'host "example.test"))))
    (eq? 'local (access-locality "127.0.0.1" headers))))

;; "an entry with an unknown key, a password that is not a hash, an enabled flag
;;  that is not a boolean, or a duplicated username rejects the whole file"
(define (users-text . entries)
  (format #f "(users ~a)" (string-join entries " ")))

(define (account username . fields)
  (format #f "(account (username ~s) ~a)"
          username (string-join fields " ")))

;; The store holds what the deployment's hasher produced, so the fixture
;; produces it the same way: a literal digest would test only that two strings
;; differ.
(define a-hash (format #f "(password (hash ~s))" (access-hash "right")))

(check-that "access: a well-formed account store parses"
  (let ((store (access-read-users
                (users-text (account "alice" a-hash "(enabled #t)")))))
    (= 1 (length store))))

(check-that "access: an unknown key rejects the whole file"
  (catch #t
    (lambda ()
      (access-read-users (users-text (account "alice" a-hash "(enabled #t)"
                                              "(surprise 1)")))
      #f)
    (lambda (key . args) #t)))

(check-that "access: a password that is not a hash rejects the file"
  (catch #t
    (lambda ()
      (access-read-users (users-text (account "alice" "(password (plain \"hunter2\"))"
                                              "(enabled #t)")))
      #f)
    (lambda (key . args) #t)))

(check-that "access: a non-boolean enabled flag rejects the file"
  (catch #t
    (lambda ()
      (access-read-users (users-text (account "alice" a-hash "(enabled maybe)")))
      #f)
    (lambda (key . args) #t)))

(check-that "access: a duplicated username rejects the file"
  (catch #t
    (lambda ()
      (access-read-users (users-text (account "alice" a-hash "(enabled #t)")
                                     (account "alice" a-hash "(enabled #t)")))
      #f)
    (lambda (key . args) #t)))

;; "A caller is admitted, admitted under an ordinary account, or refused."
(define users
  (access-read-users
   (users-text (account "alice" a-hash "(enabled #t)")
               (account "bob" a-hash "(enabled #f)"))))

(check-that "access: admission has three outcomes"
  (let ((ok (access-admit users (list (cons 'username "alice")
                                      (cons 'password "right"))))
        (off (access-admit users (list (cons 'username "bob")
                                       (cons 'password "right"))))
        (no (access-admit users (list (cons 'username "alice")
                                      (cons 'password "wrong")))))
    (and (eq? 'admitted (access-outcome ok))
         (eq? 'refused (access-outcome off))
         (eq? 'refused (access-outcome no)))))

;; "An ordinary account meets whatever gate the deployment has configured for
;;  ordinary callers — the decision is made here, the terms of that gate are the
;;  deployment's."
(check-that "access: an ordinary account is admitted as ordinary"
  (let ((answer (access-admit users (list (cons 'username "carol")
                                          (cons 'password "irrelevant"))
                              #:ordinary (lambda (request) #t))))
    (eq? 'admitted-ordinary (access-outcome answer))))

;; "A refusal reports why. It does not report the account store, the rule that
;;  refused, or anything else that would help a caller who is not supposed to be
;;  here."
(check-that "access: a refusal names neither the store nor the rule"
  (let* ((answer (access-admit users (list (cons 'username "alice")
                                           (cons 'password "wrong"))))
         (text (format #f "~a" (access-reason answer)))
         (unknown (access-admit users (list (cons 'username "nobody")
                                            (cons 'password "wrong")))))
    ;; Two different refusals read the same from outside: a wrong password and
    ;; an unknown user must not be distinguishable.
    (and (string? text)
         (equal? text (format #f "~a" (access-reason unknown)))
         (not (string-contains text "alice"))
         (not (string-contains text "hash")))))

;; "The rule is a value of config" — a flag is not a rule.
(check-that "access: the admission rule is config, not a flag"
  (let ((m (resolve-module '(eutopia access))))
    (not (module-variable m 'access-enabled?))))

;; access.md §Scope: "It does not cover what a peer may do once admitted."
(check-that "access: admission decides nothing about what a caller may do"
  (let ((m (resolve-module '(eutopia access))))
    (and (not (module-variable m 'access-may-do))
         (not (module-variable m 'access-authorise)))))

;; ---------------------------------------------------------------------------

;;; ---------------------------------------------------------------------------
;;; The component contract, checked for every component this repository ships.
;;;
;;; assembly.md §What a component is: a module exports what it provides, the version it is,
;;; its effect body and its service, plus the reader a consumer uses. An operation reached
;;; by calling the module is a second interface.
;;; ---------------------------------------------------------------------------

(define (module-export-list name)
  "The names the module called NAME exports."
  (let ((iface (resolve-interface name)) (out '()))
    (module-for-each (lambda (sym var) (set! out (cons sym out))) iface)
    out))

(define (component-contract-holds? module)
  (let ((iface (module-export-list module)))
    (and (if (memq 'component-provides iface) #t #f)
         (if (memq 'component-version iface) #t #f))))

(check-that "eutopia-keyring exports the component contract"
  (component-contract-holds? '(eutopia keyring)))

;; keyring.md §The store this ships with: "A file that does not exist is an empty store, not an
;; error." The first write creates it, and the mode is part of the contract.
;; Each assertion gets its own file: a store that is written by one test must not be the store
;; another one opens, and a leftover directory is not something to delete on the way in.
(define *store-counter* 0)

(define (fresh-store-path)
  (set! *store-counter* (+ 1 *store-counter*))
  (string-append (or (getenv "TMPDIR") "/tmp")
                 "/eutopia-keyring-test-" (number->string (getpid))
                 "-" (number->string *store-counter*)
                 "/keyring.scm"))

(check-that "a store file that does not exist opens as an empty store"
  (let* ((path (fresh-store-path))
         (store (keyring-file-open path)))
    (and (not (file-exists? path))
         (pair? (assq 'values store))
         (pair? (assq 'declarations store)))))

(check-that "a written value reaches the file, and a second open reads it back"
  (let* ((path (fresh-store-path))
         (store (keyring-file-open path)))
    (keyring-write store 'harness "api-key" "sk-test")
    (keyring-file-save! path store)
    (equal? (keyring-resolve (keyring-file-open path) 'harness "api-key")
            "sk-test")))

(check-that "the store file is readable by its owner only"
  (let* ((path (fresh-store-path))
         (store (keyring-file-open path)))
    (keyring-write store 'harness "api-key" "sk-test")
    (keyring-file-save! path store)
    (zero? (logand (stat:perms (stat path)) #o077))))

(check-that "describing a store never exposes a value"
  (let* ((path (fresh-store-path))
         (store (keyring-file-open path)))
    (keyring-write store 'harness "api-key" "sk-secret")
    (keyring-file-save! path store)
    (not (string-contains (format #f "~s" (keyring-describe store 'harness "api-key"))
                          "sk-secret"))))

;; keyring.md §A file is the built-in store: "The component's config names it with `(path "…")`".
;; A field is a two-element list, so the value is `cadr`; `cdr` hands back a list holding the
;; path, and a store opened at a list is a store that is not where the deployment said it was.
(check-that "the config's path is the path, not a list holding it"
  (equal? (keyring-file-path '((path "/tmp/eutopia-keyring-test.scm")))
          "/tmp/eutopia-keyring-test.scm"))

(check-that "a config with no path falls back to the XDG location"
  (let ((path (keyring-file-path '())))
    (and (string? path)
         (string-contains path "eutopia/keyring.scm")
         #t)))

(format #t "~%passed: ~a  failed: ~a~%" passed failed)
(exit (if (zero? failed) 0 1))
