;; pharmaceutical-trail-system

;; Deployment authority configured at initialization
(define-constant protocol-administrator tx-sender)

;; Transaction failure response codes
(define-constant ERR_UNAUTHORIZED_ACCESS (err u400))
(define-constant ERR_RESOURCE_NOT_FOUND (err u401))
(define-constant ERR_DUPLICATE_RESOURCE (err u402))
(define-constant ERR_BOUNDARY_EXCEEDED (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_OPERATION_DENIED (err u405))
(define-constant ERR_OWNER_VERIFICATION_FAILED (err u406))
(define-constant ERR_TAG_VALIDATION_FAILED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))

;; Aggregate counter for vault entries
(define-data-var cumulative-entry-index uint u0)

;; Primary vault storage structure
(define-map vault-entries
  { entry-identifier: uint }
  {
    subject-descriptor: (string-ascii 64),
    controlling-principal: principal,
    metric-value: uint,
    inception-height: uint,
    descriptive-content: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Permission registry for vault entry visibility
(define-map permission-registry
  { entry-identifier: uint, requesting-principal: principal }
  { permission-granted: bool }
)

;; Ownership transfer function with authorization check
(define-public (reassign-entry-control (entry-identifier uint) (successor-principal principal))
  (let
    (
      (existing-entry (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (entry-is-registered entry-identifier) ERR_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get controlling-principal existing-entry) tx-sender) ERR_OPERATION_DENIED)

    (map-set vault-entries
      { entry-identifier: entry-identifier }
      (merge existing-entry { controlling-principal: successor-principal })
    )
    (ok true)
  )
)

;; Permission granting function for entry access
(define-public (authorize-entry-access (entry-identifier uint) (target-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq (get controlling-principal entry-data) tx-sender) ERR_OPERATION_DENIED)

    (ok true)
  )
)

;; Permission revocation function for entry access
(define-public (revoke-entry-access (entry-identifier uint) (target-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq (get controlling-principal entry-data) tx-sender) ERR_OPERATION_DENIED)

    (ok true)
  )
)

;; Multi-entry ownership validation function
(define-public (confirm-principal-authority 
  (principal-address principal) 
  (entry-identifiers (list 10 uint))
  (threshold-count uint)
)
  (let
    (
      (ownership-total (fold aggregate-ownership-count entry-identifiers u0))
      (entries-evaluated (len entry-identifiers))
    )
    (asserts! (> (len entry-identifiers) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (<= (len entry-identifiers) u10) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> threshold-count u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (<= threshold-count (len entry-identifiers)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (or
      (is-eq tx-sender principal-address)
      (is-eq tx-sender protocol-administrator)
    ) ERR_OPERATION_DENIED)
    (asserts! (>= ownership-total threshold-count) ERR_OWNER_VERIFICATION_FAILED)

    (ok {
      principal: principal-address,
      owned-entries: ownership-total,
      total-evaluated: entries-evaluated,
      ownership-ratio: (/ (* ownership-total u100) entries-evaluated),
      verification-height: block-height
    })
  )
)


;; Validation helper for metadata label format compliance
(define-private (verify-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validation helper for complete metadata label collection
(define-private (verify-label-collection (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter verify-label-format labels)) (len labels))
  )
)

;; Existence verification for vault entries
(define-private (entry-is-registered (entry-identifier uint))
  (is-some (map-get? vault-entries { entry-identifier: entry-identifier }))
)

;; Metric value extraction helper
(define-private (extract-metric-value (entry-identifier uint))
  (default-to u0
    (get metric-value
      (map-get? vault-entries { entry-identifier: entry-identifier })
    )
  )
)

;; Ownership counting aggregator for fold operations
(define-private (aggregate-ownership-count (entry-identifier uint) (running-total uint))
  (match (map-get? vault-entries { entry-identifier: entry-identifier })
    vault-data
      (if (is-eq (get controlling-principal vault-data) tx-sender)
        (+ running-total u1)
        running-total
      )
    running-total
  )
)

;; Entry creation function with comprehensive validation
(define-public (register-vault-entry 
  (subject-descriptor (string-ascii 64))
  (metric-value uint)
  (descriptive-content (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (generated-identifier (+ (var-get cumulative-entry-index) u1))
    )
    (asserts! (> (len subject-descriptor) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len subject-descriptor) u65) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> metric-value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< metric-value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len descriptive-content) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len descriptive-content) u129) ERR_BOUNDARY_EXCEEDED)
    (asserts! (verify-label-collection metadata-labels) ERR_TAG_VALIDATION_FAILED)

    (map-insert vault-entries
      { entry-identifier: generated-identifier }
      {
        subject-descriptor: subject-descriptor,
        controlling-principal: tx-sender,
        metric-value: metric-value,
        inception-height: block-height,
        descriptive-content: descriptive-content,
        metadata-labels: metadata-labels
      }
    )

    (map-insert permission-registry
      { entry-identifier: generated-identifier, requesting-principal: tx-sender }
      { permission-granted: true }
    )

    (var-set cumulative-entry-index generated-identifier)
    (ok generated-identifier)
  )
)

;; Entry modification function with ownership verification
(define-public (modify-vault-entry 
  (entry-identifier uint)
  (revised-subject-descriptor (string-ascii 64))
  (revised-metric-value uint)
  (revised-descriptive-content (string-ascii 128))
  (revised-metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_RESOURCE_NOT_FOUND))
    )
    (asserts! (entry-is-registered entry-identifier) ERR_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get controlling-principal current-entry) tx-sender) ERR_OPERATION_DENIED)
    (asserts! (> (len revised-subject-descriptor) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len revised-subject-descriptor) u65) ERR_BOUNDARY_EXCEEDED)
    (asserts! (> revised-metric-value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< revised-metric-value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len revised-descriptive-content) u0) ERR_BOUNDARY_EXCEEDED)
    (asserts! (< (len revised-descriptive-content) u129) ERR_BOUNDARY_EXCEEDED)
    (asserts! (verify-label-collection revised-metadata-labels) ERR_TAG_VALIDATION_FAILED)

    (map-set vault-entries
      { entry-identifier: entry-identifier }
      (merge current-entry { 
        subject-descriptor: revised-subject-descriptor, 
        metric-value: revised-metric-value, 
        descriptive-content: revised-descriptive-content, 
        metadata-labels: revised-metadata-labels 
      })
    )
    (ok true)
  )
)

;; Entry integrity verification function with multi-parameter check
(define-public (validate-entry-consistency (entry-identifier uint) (anticipated-metric uint) (anticipated-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-entries { entry-identifier: entry-identifier }) ERR_RESOURCE_NOT_FOUND))
      (stored-metric (get metric-value entry-data))
      (stored-principal (get controlling-principal entry-data))
      (stored-height (get inception-height entry-data))
    )
    (asserts! (entry-is-registered entry-identifier) ERR_RESOURCE_NOT_FOUND)
    (asserts! (> anticipated-metric u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< anticipated-metric u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (is-eq stored-metric anticipated-metric) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (is-eq stored-principal anticipated-principal) ERR_OWNER_VERIFICATION_FAILED)
    (asserts! (>= stored-height u1) ERR_BOUNDARY_EXCEEDED)
    (asserts! (or 
      (is-eq tx-sender stored-principal)
      (is-some (map-get? permission-registry { entry-identifier: entry-identifier, requesting-principal: tx-sender }))
    ) ERR_OPERATION_DENIED)

    (ok {
      validated: true,
      metric: stored-metric,
      principal: stored-principal,
      inception-block: stored-height
    })
  )
)

