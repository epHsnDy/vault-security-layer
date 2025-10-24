;; timestamped-reference-layer

;; Validation tracking map
(define-map validation-records
  { record-id: uint }
  {
    last-check-height: uint,
    checker-principal: principal,
    computed-score: uint,
    is-valid: bool
  }
)

;; Emergency containment tracking map
(define-map containment-logs
  { record-id: uint, containment-height: uint }
  {
    severity-level: uint,
    reason-description: (string-ascii 128),
    code-identifier: (string-ascii 16),
    action-taken: (string-ascii 32),
    admin-principal: principal,
    target-owner: principal,
    current-status: (string-ascii 16)
  }
)

;; System constants
(define-constant contract-admin tx-sender)
(define-data-var total-records uint u0)

;; Error constants
(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_SIZE_INVALID (err u403))
(define-constant ERR_VALUE_INVALID (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_WRONG_OWNER (err u406))
(define-constant ERR_ADMIN_REQUIRED (err u400))
(define-constant ERR_TAG_INVALID (err u407))
(define-constant ERR_NO_PERMISSION (err u408))


;; Storage map for vault records
(define-map vault-records
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-principal: principal,
    weight-value: uint,
    creation-height: uint,
    hash-signature: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Permission control map
(define-map permission-registry
  { record-id: uint, requester-principal: principal }
  { is-authorized: bool }
)

;; Validation helper functions

(define-private (does-record-exist (record-id uint))
  (is-some (map-get? vault-records { record-id: record-id }))
)

(define-private (check-ownership (record-id uint) (owner-principal principal))
  (match (map-get? vault-records { record-id: record-id })
    record-info (is-eq (get owner-principal record-info) owner-principal)
    false
  )
)

(define-private (fetch-weight (record-id uint))
  (default-to u0
    (get weight-value
      (map-get? vault-records { record-id: record-id })
    )
  )
)

(define-private (is-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (are-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-tag-valid tags)) (len tags))
  )
)

;; Core public functions

(define-public (register-new-record 
  (identifier-string (string-ascii 64))
  (weight-value uint)
  (hash-signature (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (record-id (+ (var-get total-records) u1))
    )
    (asserts! (> (len identifier-string) u0) ERR_SIZE_INVALID)
    (asserts! (< (len identifier-string) u65) ERR_SIZE_INVALID)
    (asserts! (> weight-value u0) ERR_VALUE_INVALID)
    (asserts! (< weight-value u1000000000) ERR_VALUE_INVALID)
    (asserts! (> (len hash-signature) u0) ERR_SIZE_INVALID)
    (asserts! (< (len hash-signature) u129) ERR_SIZE_INVALID)
    (asserts! (are-tags-valid tag-collection) ERR_TAG_INVALID)

    (map-insert vault-records
      { record-id: record-id }
      {
        identifier-string: identifier-string,
        owner-principal: tx-sender,
        weight-value: weight-value,
        creation-height: block-height,
        hash-signature: hash-signature,
        tag-collection: tag-collection
      }
    )

    (map-insert permission-registry
      { record-id: record-id, requester-principal: tx-sender }
      { is-authorized: true }
    )

    (var-set total-records record-id)
    (ok record-id)
  )
)

(define-public (update-existing-record 
  (record-id uint)
  (updated-identifier (string-ascii 64))
  (updated-weight uint)
  (updated-signature (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) ERR_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len updated-identifier) u0) ERR_SIZE_INVALID)
    (asserts! (< (len updated-identifier) u65) ERR_SIZE_INVALID)
    (asserts! (> updated-weight u0) ERR_VALUE_INVALID)
    (asserts! (< updated-weight u1000000000) ERR_VALUE_INVALID)
    (asserts! (> (len updated-signature) u0) ERR_SIZE_INVALID)
    (asserts! (< (len updated-signature) u129) ERR_SIZE_INVALID)
    (asserts! (are-tags-valid updated-tags) ERR_TAG_INVALID)

    (map-set vault-records
      { record-id: record-id }
      (merge record-info { 
        identifier-string: updated-identifier, 
        weight-value: updated-weight, 
        hash-signature: updated-signature, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

(define-public (change-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) ERR_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal record-info) tx-sender) ERR_UNAUTHORIZED)

    (map-set vault-records
      { record-id: record-id }
      (merge record-info { owner-principal: new-owner })
    )
    (ok true)
  )
)

(define-public (compute-security-metrics 
  (record-id uint)
  (metric-values (list 5 uint))
)
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) ERR_NOT_FOUND))
      (metric-length (len metric-values))
      (owner-principal (get owner-principal record-info))
      (age-in-blocks (- block-height (get creation-height record-info)))
    )
    (asserts! (does-record-exist record-id) ERR_NOT_FOUND)
    (asserts! (> metric-length u0) ERR_SIZE_INVALID)
    (asserts! (<= metric-length u5) ERR_SIZE_INVALID)
    (asserts! (or 
      (is-eq owner-principal tx-sender)
      (is-eq contract-admin tx-sender)
    ) ERR_UNAUTHORIZED)

    (let
      (
        (raw-score (fold + metric-values u0))
        (age-deduction (if (> age-in-blocks u1000) u10 u0))
        (weight-addition (if (> (get weight-value record-info) u1000) u5 u0))
        (tag-addition (if (> (len (get tag-collection record-info)) u3) u3 u0))
        (calculated-score (- (+ raw-score weight-addition tag-addition) age-deduction))
      )
      (asserts! (>= calculated-score u10) ERR_VALUE_INVALID)

      (map-set validation-records
        { record-id: record-id }
        {
          last-check-height: block-height,
          checker-principal: tx-sender,
          computed-score: calculated-score,
          is-valid: true
        }
      )

      (ok {
        security-score: calculated-score,
        validation-passed: true,
        validation-block: block-height,
        next-validation-due: (+ block-height u2000)
      })
    )
  )
)

(define-public (manage-bulk-permissions 
  (record-ids (list 20 uint)) 
  (requester-principals (list 20 principal)) 
  (authorization-flags (list 20 bool))
)
  (let
    (
      (ids-length (len record-ids))
      (principals-length (len requester-principals))
      (flags-length (len authorization-flags))
    )
    (asserts! (> ids-length u0) ERR_SIZE_INVALID)
    (asserts! (<= ids-length u20) ERR_SIZE_INVALID)
    (asserts! (is-eq ids-length principals-length) ERR_SIZE_INVALID)
    (asserts! (is-eq ids-length flags-length) ERR_SIZE_INVALID)

    (ok (map apply-permission-change 
      record-ids 
      requester-principals 
      authorization-flags
    ))
  )
)

(define-private (apply-permission-change 
  (record-id uint) 
  (requester-principal principal) 
  (authorization-flag bool)
)
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) false))
    )
    (if (and 
          (does-record-exist record-id)
          (is-eq (get owner-principal record-info) tx-sender)
        )
      (begin
        (if authorization-flag
          (map-set permission-registry
            { record-id: record-id, requester-principal: requester-principal }
            { is-authorized: true }
          )
          (map-set permission-registry
            { record-id: record-id, requester-principal: requester-principal }
            { is-authorized: false }
          )
        )
        true
      )
      false
    )
  )
)

(define-public (check-data-integrity (record-id uint) (signature-to-verify (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) ERR_NOT_FOUND))
      (stored-signature (get hash-signature record-info))
      (stored-weight (get weight-value record-info))
      (stored-height (get creation-height record-info))
    )
    (asserts! (does-record-exist record-id) ERR_NOT_FOUND)
    (asserts! (> (len signature-to-verify) u0) ERR_SIZE_INVALID)
    (asserts! (< (len signature-to-verify) u129) ERR_SIZE_INVALID)

    (asserts! (is-eq stored-signature signature-to-verify) ERR_SIZE_INVALID)

    (asserts! (> stored-weight u0) ERR_VALUE_INVALID)
    (asserts! (> stored-height u0) ERR_VALUE_INVALID)
    (asserts! (<= stored-height block-height) ERR_VALUE_INVALID)

    (ok {
      verified: true,
      entry-weight: stored-weight,
      verification-block: block-height,
      signature-match: true
    })
  )
)

(define-public (verify-access-level (record-id uint) (requester-principal principal) (requested-level uint))
  (let
    (
      (record-info (unwrap! (map-get? vault-records { record-id: record-id }) ERR_NOT_FOUND))
      (permission-info (map-get? permission-registry { record-id: record-id, requester-principal: requester-principal }))
    )
    (asserts! (does-record-exist record-id) ERR_NOT_FOUND)
    (asserts! (> requested-level u0) ERR_VALUE_INVALID)
    (asserts! (<= requested-level u5) ERR_VALUE_INVALID)

    (if (is-eq (get owner-principal record-info) requester-principal)
      (ok u5)
      (match permission-info
        permission-data
          (if (get is-authorized permission-data)
            (ok u3)
            ERR_NO_PERMISSION
          )
        ERR_NO_PERMISSION
      )
    )
  )
)


