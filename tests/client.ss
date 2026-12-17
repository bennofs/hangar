(import (chezscheme))
(load-shared-object "libc.so.6")
(define (connect)
  (let* ([fd ((foreign-procedure "socket" (int int int) int) 1 1 0)]
         [addr (make-bytevector 110 0)]
         [path (string->utf8 "/run/pasiv.sock")])
    (bytevector-u16-native-set! addr 0 1)
    (bytevector-copy! path 0 addr 2 (bytevector-length path))
    (unless (zero? ((foreign-procedure "connect" (int u8* int) int) fd addr 110))
      (error 'connect "pasiv socket unavailable"))
    (open-fd-input/output-port fd (buffer-mode none))))
(define (uint out n width)
  (do ([i (- width 1) (- i 1)]) ((negative? i))
    (put-u8 out (bitwise-and 255 (ash n (* -8 i))))))
(define (encode out x)
  (define (head kind n)
    (let ([base (* kind 32)])
      (if (< n 24) (put-u8 out (+ base n))
          (let ([w (cond [(< n 256) 0] [(< n 65536) 1] [(< n (expt 2 32)) 2] [else 3])])
            (put-u8 out (+ base 24 w)) (uint out n (ash 1 w))))))
  (cond [(boolean? x) (put-u8 out (if x 245 244))]
        [(integer? x) (if (< x 0) (head 1 (- -1 x)) (head 0 x))]
        [(string? x) (let ([b (string->utf8 x)]) (head 3 (bytevector-length b)) (put-bytevector out b))]
        [(vector? x) (head 4 (vector-length x)) (vector-for-each (lambda (item) (encode out item)) x)]
        [(list? x) (head 5 (length x))
         (for-each (lambda (p) (encode out (symbol->string (car p))) (encode out (cadr p))) x)]
        [else (error 'encode "unsupported" x)]))
(define (number-in p n)
  (do ([i n (- i 1)] [x 0 (+ (* x 256) (get-u8 p))]) ((zero? i) x)))
(define (decode p)
  (let* ([tag (get-u8 p)] [k (div tag 32)] [n (mod tag 32)]
         [v (if (< n 24) n (number-in p (ash 1 (- n 24))))])
    (define (many f) (let loop ([i v] [xs '()]) (if (zero? i) (reverse xs) (loop (- i 1) (cons (f) xs)))))
    (case k
      [(0) v] [(1) (- -1 v)] [(3) (utf8->string (get-bytevector-n p v))]
      [(4) (list->vector (many (lambda () (decode p))))]
      [(5) (many (lambda () (let ([key (string->symbol (decode p))]) (list key (decode p)))))]
      [(7) (case n [(20) #f] [(21) #t] [(22) 'null]
             [else (let ([b (make-bytevector 8)])
                     (bytevector-u64-set! b 0 v (endianness big))
                     (bytevector-ieee-double-ref b 0 (endianness big)))])]
      [else (error 'decode "unsupported tag" tag)])))
(define (send p x)
  (let-values ([(out bytes) (open-bytevector-output-port)])
    (encode out x)
    (let ([b (bytes)]) (uint p (bytevector-length b) 4) (put-bytevector p b) (flush-output-port p))))
(define (receive p)
  (let ([n (number-in p 4)])
    (decode (open-bytevector-input-port (get-bytevector-n p n)))))
(define namespace (make-parameter "functional"))
(define (request op . fields)
  (let ([p (connect)]) (send p `((version 1) (namespace ,(namespace)) (op ,op) ,@fields)) p))
(define (raw op . fields)
  (let* ([p (apply request op fields)] [v (receive p)]) (close-port p) v))
(define (field v key) (cadr (assq key v)))
(define (check v) (when (assq 'error v) (error 'pasiv (field v 'error))) v)
(define (api . args) (check (apply raw args)))
(define (exec pod i script)
  (let ([p (request "exec" (list 'pod pod) (list 'vm i) (list 'args (vector "sh" "-c" script)))])
    (let loop ([text ""])
      (let ([v (check (receive p))])
        (cond [(assq 'Exit v) (close-port p)
               (unless (= 0 (field v 'Exit)) (error 'exec script text)) text]
              [else (loop (string-append text (utf8->string (u8-list->bytevector
                (vector->list (field v (if (assq 'Data v) 'Data 'Error)))))))])))))
(define (pod-op op id . args)
  (apply api op (list 'pod id) '(generation 1) args))
(define (serial id)
  (utf8->string (u8-list->bytevector (vector->list
    (field (api "serial" (list 'pod id) '(vm 0)) 'data)))))
