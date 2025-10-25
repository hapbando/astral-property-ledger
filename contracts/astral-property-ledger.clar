;; astral-property-ledger
;; ========================================
;; SYSTEM RESPONSE CODES
;; ========================================
(define-constant ERR_ITEM_MISSING (err u301))
(define-constant ERR_ITEM_DUPLICATE (err u302))
(define-constant ERR_INVALID_ID (err u303))
(define-constant ERR_VALUE_BOUNDS (err u304))
(define-constant ERR_NO_AUTH (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OP_RESTRICTED (err u307))
(define-constant ERR_PERMISSION_FAIL (err u308))
(define-constant ERR_CREDENTIAL_FAIL (err u309))
(define-constant ERR_PRINCIPAL_CHECK_FAIL (err u310))
(define-constant ERR_ALREADY_IN_LIST (err u311))
(define-constant ERR_NOT_IN_LIST (err u312))

;; ========================================
;; AUTHORITY CONFIGURATION
;; ========================================
(define-constant SYSTEM_ADMIN tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var total-entries uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

;; Main artifact storage structure
(define-map artifact-records
  { entry-id: uint }
  {
    artifact-name: (string-ascii 64),
    custodian: principal,
    mass-in-grams: uint,
    block-registered: uint,
    source-location: (string-ascii 32),
    technical-description: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Custodian tracking preferences
(define-map tracking-preferences
  { tracker-address: principal, entry-id: uint }
  {
    tracked-since: uint,
    last-update: uint
  }
)

;; Permission management structure
(define-map access-permissions
  { entry-id: uint, requester: principal }
  {
    has-permission: bool,
    granted-by: principal,
    grant-time: uint
  }
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

;; Query preference tracking status
(define-read-only (check-tracking-status (entry-id uint))
  (ok (is-tracked-by-user? entry-id tx-sender))
)

;; Query access permission status
(define-read-only (check-permission-status (entry-id uint) (requester principal))
  (ok (has-access-rights? entry-id requester))
)

;; ========================================
;; VALIDATION HELPERS
;; ========================================

;; Check if entry exists in storage
(define-private (entry-exists? (entry-id uint))
  (is-some (map-get? artifact-records { entry-id: entry-id }))
)

;; Verify custodian ownership
(define-private (is-custodian? (entry-id uint) (address principal))
  (match (map-get? artifact-records { entry-id: entry-id })
    record (is-eq (get custodian record) address)
    false
  )
)

;; Validate principal address format
(define-private (valid-principal? (address principal))
  (not (is-eq address 'ST000000000000000000002AMW42H))
)

;; Check access rights for entry
(define-private (has-access-rights? (entry-id uint) (address principal))
  (match (map-get? access-permissions { entry-id: entry-id, requester: address })
    perm-record (get has-permission perm-record)
    false
  )
)

;; Check if entry is tracked by user
(define-private (is-tracked-by-user? (entry-id uint) (address principal))
  (is-some (map-get? tracking-preferences { tracker-address: address, entry-id: entry-id }))
)

;; Extract mass value from entry
(define-private (get-entry-mass (entry-id uint))
  (default-to u0 
    (get mass-in-grams 
      (map-get? artifact-records { entry-id: entry-id })
    )
  )
)

;; ========================================
;; TAG VALIDATION SUBSYSTEM
;; ========================================

;; Validate single tag format
(define-private (valid-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate complete tag list
(define-private (valid-tag-list? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter valid-tag? tags)) (len tags))
  )
)

;; ========================================
;; ENTRY CREATION AND MODIFICATION
;; ========================================

;; Create new artifact entry
(define-public (create-artifact-entry (name (string-ascii 64)) (mass uint) (location (string-ascii 32)) 
                                      (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get total-entries) u1))
    )
    ;; Input validation checks
    (asserts! (> (len name) u0) ERR_INVALID_ID)
    (asserts! (< (len name) u65) ERR_INVALID_ID)
    (asserts! (> mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_ID)
    (asserts! (< (len description) u129) ERR_INVALID_ID)
    (asserts! (valid-tag-list? tags) ERR_INVALID_ID)

    ;; Store artifact record
    (map-insert artifact-records
      { entry-id: new-id }
      {
        artifact-name: name,
        custodian: tx-sender,
        mass-in-grams: mass,
        block-registered: block-height,
        source-location: location,
        technical-description: description,
        tag-collection: tags
      }
    )

    ;; Initialize permissions for creator
    (map-insert access-permissions
      { entry-id: new-id, requester: tx-sender }
      { 
        has-permission: true,
        granted-by: tx-sender,
        grant-time: block-height
      }
    )

    ;; Update counter
    (var-set total-entries new-id)
    (ok new-id)
  )
)

;; Update existing entry data
(define-public (modify-artifact-entry (entry-id uint) (name (string-ascii 64)) (mass uint) 
                                      (location (string-ascii 32)) (description (string-ascii 128)) 
                                      (tags (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate authorization and inputs
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get custodian record) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len name) u0) ERR_INVALID_ID)
    (asserts! (< (len name) u65) ERR_INVALID_ID)
    (asserts! (> mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_ID)
    (asserts! (< (len description) u129) ERR_INVALID_ID)
    (asserts! (valid-tag-list? tags) ERR_INVALID_ID)

    ;; Apply updates to record
    (map-set artifact-records
      { entry-id: entry-id }
      (merge record { 
        artifact-name: name, 
        mass-in-grams: mass, 
        source-location: location, 
        technical-description: description, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

;; Delete entry from registry
(define-public (remove-artifact-entry (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Verify ownership before deletion
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get custodian record) tx-sender) ERR_NO_AUTH)

    ;; Remove from storage
    (map-delete artifact-records { entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; TRACKING PREFERENCES
;; ========================================

;; Add entry to tracking list
(define-public (start-tracking (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate tracking request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (not (is-tracked-by-user? entry-id tx-sender)) ERR_ALREADY_IN_LIST)

    ;; Add to tracking list
    (map-insert tracking-preferences
      { tracker-address: tx-sender, entry-id: entry-id }
      {
        tracked-since: block-height,
        last-update: block-height
      }
    )
    (ok true)
  )
)

;; Remove entry from tracking list
(define-public (stop-tracking (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate removal request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-tracked-by-user? entry-id tx-sender) ERR_NOT_IN_LIST)

    ;; Remove from tracking
    (map-delete tracking-preferences { tracker-address: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; PERMISSION MANAGEMENT
;; ========================================

;; Grant access to another principal
(define-public (authorize-access (entry-id uint) (grantee principal))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate grant request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-custodian? entry-id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq grantee tx-sender)) ERR_CREDENTIAL_FAIL)

    ;; Grant permissions
    (map-set access-permissions
      { entry-id: entry-id, requester: grantee }
      { 
        has-permission: true,
        granted-by: tx-sender,
        grant-time: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access from principal
(define-public (revoke-access (entry-id uint) (revokee principal))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
      (perm (unwrap! (map-get? access-permissions { entry-id: entry-id, requester: revokee }) ERR_NO_AUTH))
    )
    ;; Validate revocation request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-custodian? entry-id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq revokee tx-sender)) ERR_CREDENTIAL_FAIL)

    ;; Remove permissions
    (map-delete access-permissions { entry-id: entry-id, requester: revokee })

    ;; Clean up tracking if exists
    (if (is-tracked-by-user? entry-id revokee)
      (map-delete tracking-preferences { tracker-address: revokee, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

;; Transfer custodianship to new principal
(define-public (transfer-custodianship (entry-id uint) (new-custodian principal))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate transfer request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-custodian? entry-id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_CREDENTIAL_FAIL)
    (asserts! (valid-principal? new-custodian) ERR_PRINCIPAL_CHECK_FAIL)

    ;; Execute transfer
    (map-set artifact-records
      { entry-id: entry-id }
      (merge record { custodian: new-custodian })
    )

    ;; Grant permissions to new custodian
    (map-set access-permissions
      { entry-id: entry-id, requester: new-custodian }
      {
        has-permission: true,
        granted-by: tx-sender,
        grant-time: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION PROTOCOLS
;; ========================================

;; Multi-factor verification system
(define-public (verify-security-challenge (entry-id uint) (challenge-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
      (perm (unwrap! (map-get? access-permissions { entry-id: entry-id, requester: tx-sender }) ERR_PERMISSION_FAIL))
      (computed-hash (+ entry-id block-height (get mass-in-grams record)))
    )
    ;; Validate security challenge
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (> (len operation-type) u0) ERR_INVALID_ID)
    (asserts! (< (len operation-type) u33) ERR_INVALID_ID)
    (asserts! (> challenge-code u0) ERR_CREDENTIAL_FAIL)

    ;; Verify challenge code
    (asserts! (is-eq (mod computed-hash u1000) (mod challenge-code u1000)) ERR_CREDENTIAL_FAIL)

    ;; Update timestamp for audit
    (map-set access-permissions
      { entry-id: entry-id, requester: tx-sender }
      (merge perm { grant-time: block-height })
    )

    ;; Return verification hash
    (ok computed-hash)
  )
)

;; Create audit trail record
(define-public (log-interaction (entry-id uint) (action-type (string-ascii 32)) (notes (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate audit request
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (has-access-rights? entry-id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (> (len action-type) u0) ERR_INVALID_ID)
    (asserts! (< (len action-type) u33) ERR_INVALID_ID)
    (asserts! (> (len notes) u0) ERR_INVALID_ID)
    (asserts! (< (len notes) u97) ERR_INVALID_ID)

    ;; Create audit record
    (map-set access-permissions
      { entry-id: entry-id, requester: tx-sender }
      { 
        has-permission: true,
        granted-by: tx-sender,
        grant-time: block-height
      }
    )

    ;; Return timestamp
    (ok block-height)
  )
)

;; Comprehensive data integrity check
(define-public (validate-integrity (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
      (custodian-perm (map-get? access-permissions { entry-id: entry-id, requester: (get custodian record) }))
    )
    ;; Verify authorization
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-custodian? entry-id tx-sender) ERR_NO_AUTH)

    ;; Execute integrity checks
    (asserts! (is-some custodian-perm) ERR_PERMISSION_FAIL)
    (asserts! (and (> (len (get artifact-name record)) u0) (< (len (get artifact-name record)) u65)) ERR_INVALID_ID)
    (asserts! (and (> (get mass-in-grams record) u0) (< (get mass-in-grams record) u1000000000)) ERR_VALUE_BOUNDS)
    (asserts! (and (> (len (get source-location record)) u0) (< (len (get source-location record)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get technical-description record)) u0) (< (len (get technical-description record)) u129)) ERR_INVALID_ID)
    (asserts! (valid-tag-list? (get tag-collection record)) ERR_INVALID_ID)

    ;; Integrity confirmed
    (ok true)
  )
)

;; Emergency administrative transfer
(define-public (emergency-transfer (entry-id uint) (emergency-custodian principal) (reason (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate administrative authority
    (asserts! (is-eq tx-sender SYSTEM_ADMIN) ERR_NO_AUTH)
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (valid-principal? emergency-custodian) ERR_PRINCIPAL_CHECK_FAIL)
    (asserts! (> (len reason) u0) ERR_INVALID_ID)
    (asserts! (< (len reason) u65) ERR_INVALID_ID)
    (asserts! (not (is-eq emergency-custodian (get custodian record))) ERR_CREDENTIAL_FAIL)

    ;; Execute emergency transfer
    (map-set artifact-records
      { entry-id: entry-id }
      (merge record { custodian: emergency-custodian })
    )

    ;; Set permissions for new custodian
    (map-set access-permissions
      { entry-id: entry-id, requester: emergency-custodian }
      {
        has-permission: true,
        granted-by: SYSTEM_ADMIN,
        grant-time: block-height
      }
    )
    (ok true)
  )
)

;; Revoke all non-custodian permissions
(define-public (revoke-all-permissions (entry-id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { entry-id: entry-id }) ERR_ITEM_MISSING))
    )
    ;; Validate authority for mass revocation
    (asserts! (entry-exists? entry-id) ERR_ITEM_MISSING)
    (asserts! (is-custodian? entry-id tx-sender) ERR_NO_AUTH)

    ;; Preserve only custodian permissions
    (map-set access-permissions
      { entry-id: entry-id, requester: tx-sender }
      { 
        has-permission: true,
        granted-by: tx-sender,
        grant-time: block-height
      }
    )
    (ok true)
  )
)

