;;; eutopia-keyring — the harness's own credentials.
;;;
;;; Written from docs/reference/keyring.md.
;;;
;;; The component is deliberately narrow: it resolves a reference to a value,
;;; describes a reference without exposing it, writes a value, forgets one. It
;;; serves the harness domain and nothing else — a component that runs on behalf
;;; of a model is refused here, not trusted with a narrower view.

(define-module (eutopia keyring)
  #:use-module (eutopia cordis)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 format)
  #:export (
            component-provides component-version
            keyring-effect-body keyring-service service-ref
            keyring-open keyring-resolve keyring-describe
            keyring-write keyring-forget
            keyring-capabilities))

(define-syntax domain
  (syntax-rules () ((_ v) (list 'domain v))))

(define (declarations-of store)
  (let ((p (assq 'declarations store)))
    (and p (cdr p))))

(define (values-of store)
  (let ((p (assq 'values store)))
    (and p (cdr p))))

(define (capabilities store domain)
  "What a store says it can do in DOMAIN. A declaration is per domain: the same
   store may be writable in one and read-only in another."
  (let ((entry (assq domain (declarations-of store))))
    (and entry (cdr entry))))

(define (keyring-capabilities store domain)
  (capabilities store domain))

(define (require-capability store domain operation)
  (let ((caps (capabilities store domain)))
    (cond
     ((not caps)
      (error "keyring: the store declares no domain" domain))
     ((not (memq operation caps))
      ;; Both named: the operation this component needs, and the store that
      ;; cannot provide it. A store that cannot do what is asked reports that at
      ;; load, not as an empty value at the moment of use.
      (error "keyring: the store cannot" operation "in domain" domain
             "-- it declares" caps)))))

;; ---------------------------------------------------------------------------
;; Opening
;; ---------------------------------------------------------------------------

(define* (keyring-open store #:key (domain 'harness))
  "Open the keyring over STORE for DOMAIN.

   Only the harness domain is served. A model-facing domain is refused rather
   than given a narrower view: the separation is the component's, not the
   caller's."
  (when (not (eq? domain 'harness))
    (error "keyring: serves the harness domain only; refused" domain))
  (unless (declarations-of store)
    (error "keyring: the store declares no capabilities"))
  ;; What this component needs, checked against what the store declares.
  (require-capability store 'harness 'read)
  (require-capability store 'harness 'write)
  (list 'keyring (cons 'store store) (cons 'domain 'harness)))

;; ---------------------------------------------------------------------------
;; The four operations
;; ---------------------------------------------------------------------------

(define (keyring-resolve store domain* name)
  "Resolve a reference to a value, reading the store now rather than at
   configuration: a credential changed in the store reaches the next operation
   without a restart."
  (require-capability store domain* 'read)
  (let ((hit (assoc (cons domain* name) (values-of store))))
    (and hit (cdr hit))))

(define (keyring-describe store domain* name)
  "Describe a reference without exposing it. The value is never part of the
   description; a masked preview is the store's to generate, not this
   component's."
  (let ((value (keyring-resolve store domain* name)))
    (if value
        (format #f "~a/~a: configured (~a bytes, not shown)"
                domain* name (string-length (format #f "~a" value)))
        (format #f "~a/~a: not configured" domain* name))))

(define (keyring-write store domain* name value)
  "Write a value into the store."
  (require-capability store domain* 'write)
  (let ((cell (assq 'values store)))
    (set-cdr! cell (cons (cons (cons domain* name) value) (cdr cell))))
  value)

(define (keyring-forget store domain* name)
  "Forget a reference. Forgetting is an operation, not a rewrite of the store."
  (require-capability store domain* 'write)
  (let ((cell (assq 'values store)))
    (set-cdr! cell (remove (lambda (pair) (equal? (car pair) (cons domain* name)))
                           (cdr cell))))
  #t)

;; ---------------------------------------------------------------------------
;; The component
;; ---------------------------------------------------------------------------

(define (component-provides) '(eutopia-keyring))
(define (component-version) "0.1.0")

(define (service-ref service key)
  "The operation KEY of SERVICE; one it does not carry is an error at the call site."
  (let ((p (assq key (cdr service))))
    (if p (cdr p) (error "eutopia-keyring: the service has no" key))))

(define (keyring-service)
  "What a consumer of this component may call."
  (list 'service
        (cons 'open keyring-open)
        (cons 'resolve keyring-resolve)
        (cons 'describe keyring-describe)
        (cons 'write keyring-write)
        (cons 'forget keyring-forget)
        (cons 'capabilities keyring-capabilities)))

(define (keyring-effect-body ctx config)
  "The component's effect body. The kernel calls it as `(body instance-ctx config)`."
  (ctx-provide ctx 'eutopia-keyring (keyring-service)))

