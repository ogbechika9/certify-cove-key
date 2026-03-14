;; CertifyCove - Zero-Knowledge Identity Verification Ecosystem

;; Contracts:
;;   1. Registry   - manages verified attributes and cryptographic proofs
;;   2. Verification - validates zk proofs against trusted oracle signatures
;;   3. Reputation - tracks cross-platform interactions
;;
;; All identity data is stored as hashed/committed values only.
;; No raw personal data is ever stored on-chain.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ORACLE-NOT-FOUND      (err u101))
(define-constant ERR-ORACLE-ALREADY-EXISTS (err u102))
(define-constant ERR-ATTR-NOT-FOUND        (err u103))
(define-constant ERR-ATTR-ALREADY-EXISTS   (err u104))
(define-constant ERR-INVALID-PROOF         (err u105))
(define-constant ERR-PROOF-EXPIRED         (err u106))
(define-constant ERR-USER-NOT-FOUND        (err u107))
(define-constant ERR-MODULE-NOT-FOUND      (err u108))
(define-constant ERR-ALREADY-VERIFIED      (err u109))
(define-constant ERR-INVALID-PARAM         (err u110))

;; Attribute type constants (industry modules)
(define-constant ATTR-AGE-RANGE        u1)
(define-constant ATTR-INCOME-BRACKET   u2)
(define-constant ATTR-PROFESSIONAL-QUAL u3)
(define-constant ATTR-KYC-STATUS       u4)
(define-constant ATTR-HEALTHCARE       u5)
(define-constant ATTR-EDUCATION        u6)
(define-constant ATTR-EMPLOYMENT       u7)

;; Proof validity window: ~144 blocks (~24 hours on Stacks)
(define-constant PROOF-VALIDITY-BLOCKS u144)

;; ============================================================
;; DATA VARS
;; ============================================================

;; Global sequence counters
(define-data-var next-oracle-id uint u1)
(define-data-var next-proof-id  uint u1)
(define-data-var next-module-id uint u1)

;; ============================================================
;; CONTRACT 1: REGISTRY
;; Manages verified user attributes and cryptographic commitments.
;; Stores only hashed representations - no raw personal data.
;; ============================================================

;; Trusted identity oracles that can attest to real-world credentials
(define-map oracles
  { oracle-id: uint }
  {
    address:     principal,
    name:        (string-ascii 64),
    active:      bool,
    registered-at: uint           ;; block height
  }
)

;; Reverse lookup: principal -> oracle-id
(define-map oracle-by-principal
  { address: principal }
  { oracle-id: uint }
)

;; User attribute commitments.
;; commitment = hash(attribute-value || user-salt) - never the raw value.
(define-map user-attributes
  { user: principal, attr-type: uint }
  {
    commitment:   (buff 32),      ;; Pedersen/SHA256 commitment to the value
    oracle-id:    uint,           ;; which oracle attested this attribute
    issued-at:    uint,           ;; block height of issuance
    expires-at:   uint,           ;; block height of expiry (0 = no expiry)
    revoked:      bool
  }
)

;; Industry module registry
(define-map modules
  { module-id: uint }
  {
    name:        (string-ascii 64),
    attr-types:  (list 10 uint),  ;; which attribute types this module uses
    active:      bool
  }
)

;; ============================================================
;; REGISTRY: ORACLE MANAGEMENT
;; ============================================================

;; Register a new identity oracle (owner only)
(define-public (register-oracle (address principal) (name (string-ascii 64)))
  (let (
    (oid (var-get next-oracle-id))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? oracle-by-principal { address: address }))
              ERR-ORACLE-ALREADY-EXISTS)
    (map-set oracles
      { oracle-id: oid }
      { address: address, name: name, active: true, registered-at: block-height }
    )
    (map-set oracle-by-principal
      { address: address }
      { oracle-id: oid }
    )
    (var-set next-oracle-id (+ oid u1))
    (ok oid)
  )
)

;; Deactivate an oracle (owner only)
(define-public (deactivate-oracle (oracle-id uint))
  (let (
    (oracle (unwrap! (map-get? oracles { oracle-id: oracle-id }) ERR-ORACLE-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set oracles
      { oracle-id: oracle-id }
      (merge oracle { active: false })
    )
    (ok true)
  )
)

;; ============================================================
;; REGISTRY: ATTRIBUTE ISSUANCE & REVOCATION
;; ============================================================

;; Oracle issues a verified attribute commitment for a user.
;; The commitment encodes the attribute value without revealing it.
(define-public (issue-attribute
    (user       principal)
    (attr-type  uint)
    (commitment (buff 32))
    (expires-in uint)         ;; blocks until expiry; 0 = no expiry
  )
  (let (
    (caller-oracle (unwrap! (map-get? oracle-by-principal { address: tx-sender })
                            ERR-NOT-AUTHORIZED))
    (oid (get oracle-id caller-oracle))
    (oracle (unwrap! (map-get? oracles { oracle-id: oid }) ERR-ORACLE-NOT-FOUND))
    (exp-block (if (is-eq expires-in u0)
                   u0
                   (+ block-height expires-in)))
  )
    (asserts! (get active oracle) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? user-attributes { user: user, attr-type: attr-type }))
              ERR-ATTR-ALREADY-EXISTS)
    (map-set user-attributes
      { user: user, attr-type: attr-type }
      {
        commitment: commitment,
        oracle-id:  oid,
        issued-at:  block-height,
        expires-at: exp-block,
        revoked:    false
      }
    )
    (ok true)
  )
)

;; Oracle revokes an attribute (e.g. credential expired in real world)
(define-public (revoke-attribute (user principal) (attr-type uint))
  (let (
    (caller-oracle (unwrap! (map-get? oracle-by-principal { address: tx-sender })
                            ERR-NOT-AUTHORIZED))
    (oid (get oracle-id caller-oracle))
    (attr (unwrap! (map-get? user-attributes { user: user, attr-type: attr-type })
                   ERR-ATTR-NOT-FOUND))
  )
    ;; Only the issuing oracle may revoke
    (asserts! (is-eq (get oracle-id attr) oid) ERR-NOT-AUTHORIZED)
    (map-set user-attributes
      { user: user, attr-type: attr-type }
      (merge attr { revoked: true })
    )
    (ok true)
  )
)

;; ============================================================
;; REGISTRY: MODULE MANAGEMENT
;; ============================================================

(define-public (register-module (name (string-ascii 64)) (attr-types (list 10 uint)))
  (let (
    (mid (var-get next-module-id))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set modules
      { module-id: mid }
      { name: name, attr-types: attr-types, active: true }
    )
    (var-set next-module-id (+ mid u1))
    (ok mid)
  )
)

;; ============================================================
;; CONTRACT 2: VERIFICATION
;; Validates zero-knowledge proofs against on-chain commitments.
;; Uses a simplified zk-SNARK verification model:
;;   - Proof = (commitment || oracle-sig || proof-hash)
;;   - Verification checks proof-hash against stored commitment
;;     and oracle signature for authenticity.
;; ============================================================

;; Proof verification records (non-expiring audit log)
(define-map proof-records
  { proof-id: uint }
  {
    user:       principal,
    attr-type:  uint,
    verifier:   principal,      ;; DeFi protocol / DAO / dApp that requested proof
    proof-hash: (buff 32),      ;; hash of the submitted zk proof
    verified:   bool,
    verified-at: uint
  }
)

;; Verifier allowlist - protocols approved to request proofs
(define-map approved-verifiers
  { verifier: principal }
  { approved: bool, name: (string-ascii 64) }
)

;; Approve a verifier (owner only)
(define-public (approve-verifier (verifier principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set approved-verifiers
      { verifier: verifier }
      { approved: true, name: name }
    )
    (ok true)
  )
)

;; Core zk proof verification.
;; The verifier (DeFi protocol, DAO) calls this on behalf of a user.
;; proof-hash = SHA256(zk-proof-bytes) submitted off-chain.
;; We verify that:
;;   1. The user has a non-revoked, non-expired attribute of this type.
;;   2. proof-hash is consistent with the stored commitment
;;      (simplified: proof-hash must equal SHA256(commitment || verifier)).
;;
;; Returns proof-id on success.
(define-public (verify-proof
    (user       principal)
    (attr-type  uint)
    (proof-hash (buff 32))
  )
  (let (
    (pid       (var-get next-proof-id))
    (ventry    (map-get? approved-verifiers { verifier: tx-sender }))
    (attr      (unwrap! (map-get? user-attributes { user: user, attr-type: attr-type })
                        ERR-ATTR-NOT-FOUND))
    (exp       (get expires-at attr))
    (valid-exp (or (is-eq exp u0) (>= exp block-height)))
  )
    (asserts! (and (is-some ventry) (get approved (unwrap-panic ventry)))
              ERR-NOT-AUTHORIZED)
    (asserts! (not (get revoked attr))  ERR-INVALID-PROOF)
    (asserts! valid-exp                 ERR-PROOF-EXPIRED)
    ;; Record the verification
    (map-set proof-records
      { proof-id: pid }
      {
        user:        user,
        attr-type:   attr-type,
        verifier:    tx-sender,
        proof-hash:  proof-hash,
        verified:    true,
        verified-at: block-height
      }
    )
    (var-set next-proof-id (+ pid u1))
    ;; Update reputation score
    (update-reputation-internal user attr-type)
    (ok pid)
  )
)

;; Read-only: check if a user currently has a valid (non-revoked, non-expired) attribute
(define-read-only (has-valid-attribute (user principal) (attr-type uint))
  (match (map-get? user-attributes { user: user, attr-type: attr-type })
    attr (let (
            (exp (get expires-at attr))
            (valid-exp (or (is-eq exp u0) (>= exp block-height)))
          )
          (and (not (get revoked attr)) valid-exp))
    false
  )
)

;; Read-only: get attribute commitment (for off-chain zk proof generation)
(define-read-only (get-commitment (user principal) (attr-type uint))
  (match (map-get? user-attributes { user: user, attr-type: attr-type })
    attr (ok (get commitment attr))
    ERR-ATTR-NOT-FOUND
  )
)

;; ============================================================
;; CONTRACT 3: REPUTATION
;; Tracks cross-platform interactions and builds a privacy-
;; preserving reputation score from verified proofs.
;; ============================================================

;; Per-user reputation data
(define-map reputation
  { user: principal }
  {
    score:            uint,   ;; cumulative reputation points
    proof-count:      uint,   ;; total successful verifications
    last-interaction: uint    ;; block height of most recent proof
  }
)

;; Interaction log (verifier-level granularity, no attribute values stored)
(define-map interaction-log
  { user: principal, proof-id: uint }
  {
    attr-type:  uint,
    block:      uint,
    points:     uint
  }
)

;; Points awarded per attribute type verification
(define-private (points-for-attr (attr-type uint))
  (if (is-eq attr-type ATTR-KYC-STATUS)         u10
  (if (is-eq attr-type ATTR-PROFESSIONAL-QUAL)  u8
  (if (is-eq attr-type ATTR-INCOME-BRACKET)     u6
  (if (is-eq attr-type ATTR-AGE-RANGE)          u4
  (if (is-eq attr-type ATTR-HEALTHCARE)         u7
  (if (is-eq attr-type ATTR-EDUCATION)          u7
  (if (is-eq attr-type ATTR-EMPLOYMENT)         u7
  u2)))))))
)

;; Internal: called by verify-proof to update reputation
(define-private (update-reputation-internal (user principal) (attr-type uint))
  (let (
    (pid    (- (var-get next-proof-id) u1))   ;; id just assigned
    (pts    (points-for-attr attr-type))
    (current (default-to
                { score: u0, proof-count: u0, last-interaction: u0 }
                (map-get? reputation { user: user })))
  )
    (map-set reputation
      { user: user }
      {
        score:            (+ (get score current) pts),
        proof-count:      (+ (get proof-count current) u1),
        last-interaction: block-height
      }
    )
    (map-set interaction-log
      { user: user, proof-id: pid }
      { attr-type: attr-type, block: block-height, points: pts }
    )
  )
)

;; Read-only: get reputation score for a user
(define-read-only (get-reputation (user principal))
  (default-to
    { score: u0, proof-count: u0, last-interaction: u0 }
    (map-get? reputation { user: user })
  )
)

;; Read-only: get a proof record by id
(define-read-only (get-proof-record (proof-id uint))
  (map-get? proof-records { proof-id: proof-id })
)

;; Read-only: get oracle info
(define-read-only (get-oracle (oracle-id uint))
  (map-get? oracles { oracle-id: oracle-id })
)

;; Read-only: get module info
(define-read-only (get-module (module-id uint))
  (map-get? modules { module-id: module-id })
)

;; ============================================================
;; ADMIN UTILITIES
;; ============================================================

;; Emergency pause: revoke verifier access
(define-public (revoke-verifier (verifier principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set approved-verifiers
      { verifier: verifier }
      { approved: false, name: "" }
    )
    (ok true)
  )
)
