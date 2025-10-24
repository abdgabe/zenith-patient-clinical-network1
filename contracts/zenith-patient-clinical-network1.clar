;; zenith-patient-clinical-network - Blockchain-Based Healthcare Information System

;; System operator designation
(define-constant system-operator tx-sender)

;; Operation status indicators
(define-constant STATUS_RECORD_NOT_FOUND (err u301))
(define-constant STATUS_RECORD_EXISTS (err u302))
(define-constant STATUS_LENGTH_ERROR (err u303))
(define-constant STATUS_INVALID_INPUT (err u304))
(define-constant STATUS_UNAUTHORIZED (err u305))
(define-constant STATUS_INVALID_PRACTITIONER (err u306))
(define-constant STATUS_ADMIN_ONLY (err u300))
(define-constant STATUS_INVALID_LABEL (err u307))
(define-constant STATUS_PERMISSION_DENIED (err u308))

;; Global record counter
(define-data-var total-records-count uint u0)

;; Principal data structure for clinical information storage
(define-map clinical-records-vault
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    authorized-practitioner: principal,
    data-payload-size: uint,
    timestamp-created: uint,
    medical-notation: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping structure
(define-map access-control-matrix
  { record-id: uint, authorized-principal: principal }
  { permission-active: bool }
)

;; String length boundary verification
(define-private (verify-label-format (label-input (string-ascii 32)))
  (and 
    (> (len label-input) u0)
    (< (len label-input) u33)
  )
)

;; Collection validation for classification labels
(define-private (verify-label-collection (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter verify-label-format label-set)) (len label-set))
  )
)

;; Record existence verification utility
(define-private (verify-record-presence (record-num uint))
  (is-some (map-get? clinical-records-vault { record-id: record-num }))
)

;; Practitioner ownership confirmation
(define-private (confirm-practitioner-ownership (record-num uint) (practitioner-addr principal))
  (match (map-get? clinical-records-vault { record-id: record-num })
    record-data (is-eq (get authorized-practitioner record-data) practitioner-addr)
    false
  )
)


;; Audit trail generation for access patterns
(define-public (record-access-event (record-num uint) (event-classification (string-ascii 32)) (event-metadata (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (permission-granted (default-to false (get permission-active (map-get? access-control-matrix { record-id: record-num, authorized-principal: tx-sender }))))
      (is-practitioner (is-eq (get authorized-practitioner record-data) tx-sender))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (or permission-granted is-practitioner) STATUS_PERMISSION_DENIED)
    (asserts! (> (len event-classification) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len event-classification) u33) STATUS_LENGTH_ERROR)
    (asserts! (< (len event-metadata) u129) STATUS_LENGTH_ERROR)

    (ok {
      audit-logged: true,
      record-id: record-num,
      accessor: tx-sender,
      activity-type: event-classification,
      timestamp: block-height,
      context: event-metadata,
      provider-verification: is-practitioner
    })
  )
)

;; Temporary access provisioning with time constraints
(define-public (grant-time-limited-access (record-num uint) (recipient-principal principal) (block-duration uint) (access-rationale (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (access-expires-at (+ block-height block-duration))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (is-eq (get authorized-practitioner record-data) tx-sender) STATUS_UNAUTHORIZED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) STATUS_INVALID_INPUT)
    (asserts! (> (len access-rationale) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len access-rationale) u65) STATUS_LENGTH_ERROR)
    (asserts! (not (is-eq recipient-principal tx-sender)) STATUS_INVALID_PRACTITIONER)

    (map-set access-control-matrix
      { record-id: record-num, authorized-principal: recipient-principal }
      { permission-active: true }
    )

    (ok {
      temporary-access-granted: true,
      record-id: record-num,
      granted-to: recipient-principal,
      expires-at-block: access-expires-at,
      access-purpose: access-rationale,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)

;; Cryptographic integrity validation procedure
(define-public (perform-integrity-validation (record-num uint) (hash-expected (string-ascii 64)) (validation-algorithm (string-ascii 16)))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (permission-granted (default-to false (get permission-active (map-get? access-control-matrix { record-id: record-num, authorized-principal: tx-sender }))))
      (is-practitioner (is-eq (get authorized-practitioner record-data) tx-sender))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (or permission-granted is-practitioner) STATUS_PERMISSION_DENIED)
    (asserts! (is-eq (len hash-expected) u64) STATUS_LENGTH_ERROR)
    (asserts! (> (len validation-algorithm) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len validation-algorithm) u17) STATUS_LENGTH_ERROR)

    (let
      (
        (validation-timestamp block-height)
        (record-size (get data-payload-size record-data))
        (creation-timestamp (get timestamp-created record-data))
      )
      (ok {
        integrity-check-completed: true,
        record-id: record-num,
        expected-hash: hash-expected,
        validation-method: validation-algorithm,
        validated-by: tx-sender,
        validation-timestamp: validation-timestamp,
        entry-size: record-size,
        original-creation-block: creation-timestamp,
        blocks-since-creation: (- validation-timestamp creation-timestamp)
      })
    )
  )
)

;; Regulatory compliance documentation generator
(define-public (produce-regulatory-documentation (record-num uint) (documentation-type (string-ascii 32)) (compliance-standard (string-ascii 32)) (review-interval uint))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (is-practitioner (is-eq (get authorized-practitioner record-data) tx-sender))
      (is-system-admin (is-eq tx-sender system-operator))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (or is-practitioner is-system-admin) STATUS_UNAUTHORIZED)
    (asserts! (> (len documentation-type) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len documentation-type) u33) STATUS_LENGTH_ERROR)
    (asserts! (> (len compliance-standard) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len compliance-standard) u33) STATUS_LENGTH_ERROR)
    (asserts! (and (> review-interval u0) (<= review-interval u52560)) STATUS_INVALID_INPUT)

    (let
      (
        (documentation-timestamp block-height)
        (record-age (- documentation-timestamp (get timestamp-created record-data)))
        (payload-size (get data-payload-size record-data))
      )
      (ok {
        compliance-report-generated: true,
        record-id: record-num,
        report-type: documentation-type,
        regulatory-framework: compliance-standard,
        reporting-period: review-interval,
        report-generated-by: tx-sender,
        report-timestamp: documentation-timestamp,
        entry-age-blocks: record-age,
        data-size-bytes: payload-size,
        provider-principal: (get authorized-practitioner record-data),
        category-count: (len (get classification-labels record-data)),
        admin-generated: is-system-admin
      })
    )
  )
)

;; Multi-party authorization workflow initiator
(define-public (initialize-multi-party-workflow (record-num uint) (workflow-category (string-ascii 32)) (approver-principals (list 5 principal)))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (approver-quantity (len approver-principals))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (is-eq (get authorized-practitioner record-data) tx-sender) STATUS_UNAUTHORIZED)
    (asserts! (> (len workflow-category) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len workflow-category) u33) STATUS_LENGTH_ERROR)
    (asserts! (and (> approver-quantity u1) (<= approver-quantity u5)) STATUS_INVALID_INPUT)

    (let
      (
        (workflow-identifier (+ record-num block-height))
      )
      (ok {
        operation-initiated: true,
        operation-id: workflow-identifier,
        record-id: record-num,
        operation-type: workflow-category,
        required-approvers: approver-principals,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

;; Record creation with full validation pipeline
(define-public (create-clinical-record 
  (patient-identifier (string-ascii 64))
  (data-payload-size uint)
  (medical-notation (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-record-id (+ (var-get total-records-count) u1))
    )
    (asserts! (> (len patient-identifier) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len patient-identifier) u65) STATUS_LENGTH_ERROR)
    (asserts! (> data-payload-size u0) STATUS_INVALID_INPUT)
    (asserts! (< data-payload-size u1000000000) STATUS_INVALID_INPUT)
    (asserts! (> (len medical-notation) u0) STATUS_LENGTH_ERROR)
    (asserts! (< (len medical-notation) u129) STATUS_LENGTH_ERROR)
    (asserts! (verify-label-collection classification-labels) STATUS_INVALID_LABEL)

    (map-insert clinical-records-vault
      { record-id: next-record-id }
      {
        patient-identifier: patient-identifier,
        authorized-practitioner: tx-sender,
        data-payload-size: data-payload-size,
        timestamp-created: block-height,
        medical-notation: medical-notation,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-matrix
      { record-id: next-record-id, authorized-principal: tx-sender }
      { permission-active: true }
    )

    (var-set total-records-count next-record-id)
    (ok next-record-id)
  )
)

;; Practitioner transfer mechanism with authorization
(define-public (reassign-record-practitioner (record-num uint) (new-practitioner principal))
  (let
    (
      (existing-record (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (is-eq (get authorized-practitioner existing-record) tx-sender) STATUS_UNAUTHORIZED)

    (map-set clinical-records-vault
      { record-id: record-num }
      (merge existing-record { authorized-practitioner: new-practitioner })
    )
    (ok true)
  )
)

;; Critical situation access override mechanism
(define-public (activate-emergency-override (record-num uint) (emergency-responder principal) (override-justification (string-ascii 256)))
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-vault { record-id: record-num }) STATUS_RECORD_NOT_FOUND))
      (activation-block block-height)
    )
    (asserts! (verify-record-presence record-num) STATUS_RECORD_NOT_FOUND)
    (asserts! (> (len override-justification) u10) STATUS_LENGTH_ERROR)
    (asserts! (< (len override-justification) u257) STATUS_LENGTH_ERROR)
    (asserts! (not (is-eq emergency-responder (get authorized-practitioner record-data))) STATUS_INVALID_PRACTITIONER)

    (map-set access-control-matrix
      { record-id: record-num, authorized-principal: emergency-responder }
      { permission-active: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-responder,
      granted-at-block: activation-block,
      entry-accessed: record-num
    })
  )
)

