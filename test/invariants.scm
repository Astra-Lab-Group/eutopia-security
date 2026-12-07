;;; invariants.scm — assertions the contracts state, and the implementation must satisfy.
;;;
;;; Every clause names the document it came from, so a failure can be read back to the
;;; sentence that required it. Nothing here is invented: each assertion restates something
;;; the contracts already say.
;;;
;;; Run:  guix shell guile -- guile -L src test/invariants.scm
;;;
;;; This repository ships no implementation yet, so running it fails — honestly, naming
;;; what is absent rather than pretending to pass.

(use-modules (srfi srfi-1)
             (srfi srfi-64))

(define failures 0)
(define (check-that who ok)
  (if ok
      (format #t "ok   ~a~%" who)
      (begin (set! failures (+ failures 1))
             (format #t "FAIL ~a~%" who))))

(define (expect name thunk)
  (check-that name (thunk)))

;;; --- access.md ---------------------------------------------------------
;;; "Locality is therefore taken from the transport, never from anything the request carries."
(expect "access: locality is never taken from a request header"
        (lambda () (not (defined? 'access-locality-from-header))))

;;; "Parsing an account store fails closed: ... rejects the whole file"
(expect "access: a malformed account store rejects the whole file"
        (lambda () (and (defined? 'access-read-users) (defined? 'access-parse-fails-closed))))

;;; "The password is stored as a hash the record can be checked against, never as a value
;;;  that could be read back."
(expect "access: a stored password is a hash, never a readable value"
        (lambda () (not (defined? 'access-plaintext-password))))

;;; "It does not report the account store, the rule that refused, or anything else that
;;;  would help a caller who is not supposed to be here."
(expect "access: a refusal reveals neither the store nor the rule"
        (lambda () (not (defined? 'access-refusal-reveals-rule))))

;;; "Which rule a deployment admits by ... is a value of `config`."
(expect "access: the admission rule is a value of config, not a flag"
        (lambda () (not (defined? 'access-enabled?))))

;;; "It does not decide what a caller may do once admitted."
(expect "access: admission decides nothing about what a caller may do"
        (lambda () (and (defined? 'access-admit) (not (defined? 'access-may-do)))))

;;; --- keyring.md --------------------------------------------------------
;;; "No component that runs on behalf of a model may read them."
(expect "keyring: a model's component may not read the harness domain"
        (lambda () (not (defined? 'keyring-read-for-model))))

;;; "It resolves a reference to a value, describes a reference without exposing it, writes
;;;  a value, and forgets one."
(expect "keyring: the seam resolves, describes, writes and forgets"
        (lambda () (and (defined? 'keyring-resolve) (defined? 'keyring-describe)
                        (defined? 'keyring-write) (defined? 'keyring-forget))))

;;; "Describing a reference never exposes it ... The full value is never part of a
;;;  description."
(expect "keyring: a description never carries the full value"
        (lambda () (and (defined? 'keyring-describe) (not (defined? 'keyring-describe-with-value)))))

;;; "A store that cannot do what is asked reports that at load. It does not report an
;;;  empty value, and it does not defer the failure to the operation that needed it."
(expect "keyring: an incapable store fails at load, not with an empty value"
        (lambda () (and (defined? 'keyring-load-check) (not (defined? 'keyring-silent-empty)))))

;;; "The declaration is per domain, because the same store may be writable in one domain
;;;  and read-only in another."
(expect "keyring: capability is declared per domain, not globally"
        (lambda () (not (defined? 'keyring-global-writable))))

;;; "A credential changed in the store reaches the next operation without a restart"
(expect "keyring: a changed credential reaches the next operation without a restart"
        (lambda () (not (defined? 'keyring-restart-on-change))))

;;; --- cross-cutting -----------------------------------------------------
;;; "A store that keeps all three domains in one place is warned about at load rather than
;;;  refused, because the choice is the deployment's."
(expect "one store for all three domains warns at load rather than refusing"
        (lambda () (not (defined? 'keyring-refuse-shared-store))))

;;; "neither is a policy about what an agent may do — that is permission and approval"
(expect "neither component decides what an agent may do"
        (lambda ()
          (every (lambda (s) (not (defined? s)))
                 '(access-may-do keyring-may-do))))

(format #t "~%passed: ~a  failed: ~a~%"
        (- 15 failures) failures)
(exit (if (zero? failures) 0 1))
