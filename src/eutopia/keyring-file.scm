;;; The keyring's built-in store: one S-expression file.
;;;
;;; keyring.md §The store this ships with: a file is the built-in store; a missing file is an
;;; empty store rather than an error; the first write creates it mode 0600 in a directory mode
;;; 0700; and every write reaches the file before it returns.
;;;
;;; S-expression because every other artefact in this project is one, and because a credential
;;; store that needs a parser of its own is a second format to keep correct.

(define-module (eutopia keyring-file)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 format)
  #:export (keyring-file-path
            keyring-file-open
            keyring-file-save!))

(define (keyring-file-path config)
  "The store's path: the entry's, or the one the XDG layout implies."
  ;; A field is a two-element list `(key value)`, so the value is `cadr`; `cdr` would hand back
  ;; a list holding the path, which is not a path.
  (let ((named (and (list? config) (assq 'path (filter pair? config)))))
    (if (and named (pair? (cdr named)))
        (cadr named)
        (string-append (or (getenv "XDG_DATA_HOME")
                           (string-append (or (getenv "HOME") ".") "/.local/share"))
                       "/eutopia/keyring.scm"))))

(define (default-store)
  "An empty store that declares what this component needs. Write is declared because the
   component writes; a store that could not write would fail at load, naming both."
  '((declarations (harness read write))
    (values)))

(define (keyring-file-open path)
  "PATH as a store. A file that does not exist is an empty store, not an error."
  (if (file-exists? path)
      (catch #t
        (lambda ()
          (let ((value (call-with-input-file path read)))
            (if (and (list? value) (assq 'values value))
                value
                (throw 'keyring-unreadable path))))
        (lambda (key . args)
          (if (eq? key 'keyring-unreadable)
              (throw key path)
              (throw 'keyring-unreadable path))))
      (default-store)))

(define (keyring-file-save! path store)
  "Write STORE to PATH, creating the directory and the file with the modes the contract states.

   The write goes to a neighbouring file and is renamed into place, so a process that dies
   part-way leaves the old store rather than half of a new one."
  (let* ((dir (dirname path))
         (tmp (string-append path ".new")))
    (unless (file-exists? dir)
      (mkdir dir #o700))
    (let ((port (open-file tmp "w")))
      (write store port)
      (newline port)
      (close-port port))
    (chmod tmp #o600)
    (rename-file tmp path)
    path))
