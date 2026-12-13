// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "./interfaces/IERC20.sol";
import {SafeERC20} from "./libraries/SafeERC20.sol";
import {IProtocolRegistry} from "./interfaces/IProtocolRegistry.sol";
import {StorageChallenge} from "./libraries/StorageChallenge.sol";

/// @title PlutusStorageEscrow
/// @notice Pinning escrow: seller pays up-front for guaranteed retention of a
///         single CID by a single replicator; replicator posts a 10% bond; any
///         peer can challenge; missed responses slash the bond.
/// @dev One contract instance per (cid, replicator) pair. Replicator-side and
///      seller-side lifecycles are intentionally small — the heavy lifting
///      (fetching, holding, building proofs) happens off-chain; the contract
///      is a commitment + payout + slashing state machine.
///
/// Lifecycle:
///   1. constructor  — the payer (seller, or factory for it) funds the fee and
///                     commits the file's Merkle root and size
///   2. bondReplicator — replicator deposits 10% bond; status → Active
///   3. openChallenge — any peer opens a challenge; it names no hash: the
///                     leaf it asks for comes from the hash of the block after
///                     the one it opened in (challengeLeaf)
///   4. respond      — replicator submits that leaf and its Merkle path within
///                     24h; the contract checks them against the committed root
///                     - valid    → challenge cleared; missCount stays put
///                     - invalid  → miss recorded
///                     - timeout  → miss recorded (no response within 24h)
///   5. releaseWeekly — anyone can call; advances lastReleaseWeek; pays replicator
///                      1/weeksInDuration of the total fee. SEE DESIGN NOTE below.
///   6. slash        — 2nd miss in same week triggers slashing: bond split
///                     (90% to seller + 10% bounty to last challenger) + remaining
///                     weekly fees refunded to seller; status → Slashed
///   7. withdrawBond — after Status.Completed, replicator reclaims their bond.
///
/// DESIGN NOTE — WEEKLY RELEASE IS UNCONDITIONAL (by design):
///   releaseWeekly() pays the replicator the weekly fee REGARDLESS of whether
///   any individual in-week miss occurred. Enforcement lives entirely in the
///   2-misses-in-a-week slash rule: the first miss is a warning; the second
///   miss immediately slashes the bond AND refunds all unreleased weekly fees
///   to the seller (the contract transitions to Status.Slashed and
///   releaseWeekly reverts from then on). This keeps the weekly-release path
///   a simple cursor advance without a per-week liveness gate, at the
///   explicit cost of paying out for a week where exactly one response was
///   missed. The trade-off is deliberate: a single missed challenge is noisy
///   (transient connectivity, gossip lag) and we prefer false-negatives on
///   payment-withholding over griefing replicators with unpaid weeks.
///
/// ERC20 SUPPORT:
///   Fee-on-transfer / rebasing tokens are NOT supported. Bond + fee
///   accounting assumes the amount debited by safeTransferFrom equals the
///   amount credited to this contract's balance. The constructor and
///   bondReplicator enforce this with an explicit balance-delta check;
///   deployments MUST use a vanilla ERC20 (USDC, DAI, WETH, etc.).
///
/// CHALLENGES ANSWERABLE BY CONSTRUCTION:
///   The escrow commits the file's Merkle root (ContentProof, leaves of
///   CONTENT_LEAF_SIZE bytes) and size at creation; the seller's award carries
///   the same root, and the replicator checks it against the content it
///   fetched before it bonds. A challenge names no hash and cannot pick its
///   leaf (StorageChallenge), so none can be opened that the content cannot
///   answer.
contract PlutusStorageEscrow {
    using SafeERC20 for IERC20;

    /// @dev Bytes per leaf of the committed file's Merkle tree. diststore's
    ///      onchain ContentLeafSize is the same number.
    uint256 public constant CONTENT_LEAF_SIZE = 256;

    // --- Constants --------------------------------------------------------

    /// @dev Challenge response window: replicator must respond within 24h.
    uint256 public constant CHALLENGE_WINDOW_SECONDS = StorageChallenge.WINDOW_SECONDS;

    /// @dev Bond is 10% of total fee.
    uint256 public constant BOND_BPS = 1_000; // 10%

    /// @dev Bounty share of slashed bond paid to the challenger who logged the 2nd miss.
    uint256 public constant BOUNTY_BPS = 1_000; // 10% of bond

    /// @dev Seconds per week, used to compute weeksInDuration.
    uint256 public constant WEEK_SECONDS = 7 days;

    // --- State ------------------------------------------------------------

    enum Status {
        Created,     // 0: constructor set parameters; seller has funded totalFee
        Active,      // 1: replicator bonded; pinning commitment live
        Completed,   // 2: full duration elapsed, all weekly releases paid out
        Slashed,     // 3: bond slashed, remainder refunded to seller
        Refunded     // 4: seller refunded before bond was posted (timeout)
    }

    // Immutable pinning parameters.
    IProtocolRegistry public immutable prc;
    IERC20 public immutable token;
    address public immutable seller;
    address public immutable replicator;
    bytes32 public immutable cidHash; // keccak256(cid-ASCII) — binds the contract to one CID
    uint256 public immutable duration;
    uint256 public immutable replicationFactor; // informational; fees are per-replicator
    uint256 public immutable totalFee;
    uint256 public immutable weeklyFee;
    uint256 public immutable weeksInDuration;
    uint256 public immutable bondAmount;
    uint256 public immutable startTime;
    uint256 public immutable endTime;
    uint256 public immutable bondDeadline; // if bond not posted by this time, seller can refund
    bytes32 public immutable contentRoot;  // Merkle root of the stored file (ContentProof)
    uint256 public immutable contentSize;  // the stored file's length in bytes

    // Mutable state.
    Status public status;
    uint256 public lastReleaseWeek;   // 0..weeksInDuration, advances on each releaseWeekly
    uint256 public missCount;          // total misses across the whole lifecycle
    uint256 public missCountThisWeek;  // resets on each weekly release
    uint256 public slashedAmount;
    address public lastChallenger;     // last address to record a missed challenge (eligible for bounty)
    uint256 public lastResponseTime;   // wall-clock of the last accepted response (used by releaseWeekly)
    bool    public bondWithdrawn;      // true once replicator reclaims bond post-completion

    // Open-challenge tracking. At most one open challenge at a time to keep
    // state cheap + prevent griefing via challenge-spam. A new challenge
    // cannot be opened while one is outstanding.
    StorageChallenge.Challenge public currentChallenge;

    // --- Events -----------------------------------------------------------

    event PinCreated(
        address indexed seller,
        address indexed replicator,
        bytes32 indexed cidHash,
        uint256 totalFee,
        uint256 bondRequired,
        uint256 duration
    );
    event ReplicatorBonded(address indexed replicator, uint256 bondAmount);
    event ChallengeOpened(address indexed challenger, uint256 seedBlock, uint256 openedAt);
    event ChallengeReseeded(uint256 seedBlock);
    event ChallengeResponded(address indexed replicator, bool ok, uint256 respondedAt);
    event ChallengeExpired(address indexed challenger, uint256 expiredAt);
    event MissLogged(address indexed challenger, uint256 weekIndex, uint256 missCountThisWeek);
    event WeeklyReleased(uint256 weekIndex, uint256 amountToReplicator);
    event BondSlashed(uint256 slashedAmount, uint256 refundToSeller, uint256 bounty, address bountyTo);
    event BondWithdrawn(address indexed replicator, uint256 amount);
    event RefundedToSeller(uint256 amount);
    event PinCompleted(uint256 totalPaid);

    // --- Errors -----------------------------------------------------------

    error OnlyReplicator();
    error OnlySeller();
    error InvalidStatus(Status current, Status required);
    error ChallengeResponseWrong();
    error BondAlreadyPosted();
    error BondNotPosted();
    error BondDeadlineNotPassed();
    error NoWeeklyReleaseReady();
    error AllWeeksReleased();
    error ZeroAddress();
    error ZeroAmount();
    error DurationTooShort();
    error FeeOnTransferUnsupported();
    error BondAlreadyWithdrawn();
    error ZeroContent();

    // --- Constructor ------------------------------------------------------

    /// @param _prc Protocol Registry Contract
    /// @param _token ERC20 used for fee + bond
    /// @param _seller Seller who funded the pin
    /// @param _payer Account the fee is pulled from: the seller, or the factory that funds the pin for it
    /// @param _replicator Replicator who will store the CID
    /// @param _cidHash keccak256 of the CID string (ASCII); binds this contract to one CID
    /// @param _duration Total pinning duration in seconds (must be multiple of WEEK_SECONDS)
    /// @param _replicationFactor Informational: how many replicators the seller paid for globally
    /// @param _feePerReplicator Total fee this replicator is owed (across the whole duration)
    /// @param _bondDeadline Unix time after which seller can refund if replicator never bonds
    /// @param _contentRoot Merkle root of the stored file, as the seller's award names it
    /// @param _contentSize The stored file's length in bytes
    constructor(
        address _prc,
        address _token,
        address _seller,
        address _payer,
        address _replicator,
        bytes32 _cidHash,
        uint256 _duration,
        uint256 _replicationFactor,
        uint256 _feePerReplicator,
        uint256 _bondDeadline,
        bytes32 _contentRoot,
        uint256 _contentSize
    ) {
        if (_prc == address(0)) revert ZeroAddress();
        if (_token == address(0)) revert ZeroAddress();
        if (_seller == address(0)) revert ZeroAddress();
        if (_payer == address(0)) revert ZeroAddress();
        if (_replicator == address(0)) revert ZeroAddress();
        if (_feePerReplicator == 0) revert ZeroAmount();
        if (_duration < WEEK_SECONDS) revert DurationTooShort();
        if (_contentRoot == bytes32(0) || _contentSize == 0) revert ZeroContent();

        prc = IProtocolRegistry(_prc);
        token = IERC20(_token);
        seller = _seller;
        replicator = _replicator;
        cidHash = _cidHash;
        duration = _duration;
        replicationFactor = _replicationFactor;
        totalFee = _feePerReplicator;
        weeksInDuration = _duration / WEEK_SECONDS;
        weeklyFee = _feePerReplicator / (_duration / WEEK_SECONDS);
        bondAmount = (_feePerReplicator * BOND_BPS) / 10_000;
        startTime = block.timestamp;
        endTime = block.timestamp + _duration;
        bondDeadline = _bondDeadline;
        contentRoot = _contentRoot;
        contentSize = _contentSize;

        // The payer must have already approved `_feePerReplicator` to this
        // contract's address. We pull it now in the constructor so the
        // contract is immediately funded with the full fee. Bond is posted
        // separately (replicator calls bondReplicator()).
        //
        // Fee-on-transfer guard: this contract is not designed for tokens
        // that apply a transfer tax / rebase / skim. We verify the
        // transferred amount equals the requested amount so mis-wired
        // deployments fail fast rather than silently accumulating a
        // shortfall that would manifest as failed weekly payouts months
        // later.
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(_payer, address(this), _feePerReplicator);
        uint256 balanceAfter = token.balanceOf(address(this));
        if (balanceAfter - balanceBefore != _feePerReplicator) revert FeeOnTransferUnsupported();

        status = Status.Created;

        emit PinCreated(
            _seller,
            _replicator,
            _cidHash,
            _feePerReplicator,
            bondAmount,
            _duration
        );
    }

    // --- Modifiers --------------------------------------------------------

    modifier onlyReplicator() {
        if (msg.sender != replicator) revert OnlyReplicator();
        _;
    }

    modifier onlySeller() {
        if (msg.sender != seller) revert OnlySeller();
        _;
    }

    modifier inStatus(Status required) {
        if (status != required) revert InvalidStatus(status, required);
        _;
    }

    // --- Replicator: bond posting ----------------------------------------

    /// @notice Replicator posts the 10% bond. Must have approved `bondAmount` first.
    /// @dev Enforces the same fee-on-transfer guard as the constructor so the
    ///      bond can be accounted for exactly during slashing + withdrawBond.
    function bondReplicator() external onlyReplicator inStatus(Status.Created) {
        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(replicator, address(this), bondAmount);
        uint256 balanceAfter = token.balanceOf(address(this));
        if (balanceAfter - balanceBefore != bondAmount) revert FeeOnTransferUnsupported();
        status = Status.Active;
        // Initialize lastResponseTime so the first week's release doesn't immediately
        // trigger a miss just because no challenge happened yet.
        lastResponseTime = block.timestamp;
        emit ReplicatorBonded(replicator, bondAmount);
    }

    /// @notice Seller can reclaim the total fee if replicator never bonded before deadline.
    function refundUnbonded() external onlySeller inStatus(Status.Created) {
        if (block.timestamp < bondDeadline) revert BondDeadlineNotPassed();
        status = Status.Refunded;
        token.safeTransfer(seller, totalFee);
        emit RefundedToSeller(totalFee);
    }

    // --- Challenges -------------------------------------------------------

    /// @notice Any peer opens a challenge. It names no hash: the challenged
    ///         leaf comes from the next block's hash (challengeLeaf).
    /// @dev A challenge that is never answered within CHALLENGE_WINDOW_SECONDS
    ///      can be converted to a miss via expireChallenge().
    function openChallenge() external inStatus(Status.Active) {
        uint256 seedBlock = StorageChallenge.open(currentChallenge, msg.sender);
        emit ChallengeOpened(msg.sender, seedBlock, block.timestamp);
    }

    /// @notice The open challenge's leaf: ready once its seed block is mined
    ///         and while that block's hash is readable (the last 256 blocks);
    ///         stale once the hash has left that horizon (reseedChallenge).
    function challengeLeaf() external view returns (bool ready, uint256 index, bool stale) {
        return StorageChallenge.leaf(currentChallenge, contentSize, CONTENT_LEAF_SIZE);
    }

    /// @notice Anyone moves an open challenge's seed to the next block once
    ///         the seed block's hash has left the EVM's 256-block horizon, so
    ///         the challenge stays answerable; its response window is unchanged.
    function reseedChallenge() external inStatus(Status.Active) {
        emit ChallengeReseeded(StorageChallenge.reseed(currentChallenge, contentSize, CONTENT_LEAF_SIZE));
    }

    /// @notice Replicator answers the open challenge, within its window, with
    ///         the challenged leaf and its Merkle path. A path that proves the
    ///         leaf against the committed root clears the challenge; any other
    ///         answer logs a miss; an answer for another index reverts
    ///         (StorageChallenge.answer).
    /// @param index The leaf index the answer was built for (challengeLeaf)
    /// @param leaf The challenged leaf's bytes (CONTENT_LEAF_SIZE, the last leaf shorter)
    /// @param proof The leaf's siblings from its level up (ContentProof.verify)
    function respond(uint256 index, bytes calldata leaf, bytes32[] calldata proof)
        external
        onlyReplicator
        inStatus(Status.Active)
    {
        (address challenger, bool ok) = StorageChallenge.answer(
            currentChallenge, contentRoot, contentSize, CONTENT_LEAF_SIZE, index, leaf, proof
        );
        if (ok) {
            lastResponseTime = block.timestamp;
            emit ChallengeResponded(replicator, true, block.timestamp);
            return;
        }
        _logMiss(challenger);
        emit ChallengeResponded(replicator, false, block.timestamp);
    }

    /// @notice After the 24h response window, any caller can finalize the
    ///         missed challenge as a miss. Typically called by the challenger
    ///         themselves because they stand to earn the bounty on slash.
    function expireChallenge() external inStatus(Status.Active) {
        address challenger = StorageChallenge.expire(currentChallenge);
        _logMiss(challenger);
        emit ChallengeExpired(challenger, block.timestamp);
    }

    /// @dev Internal miss-logger. First miss in a week → warning. Second → slash.
    function _logMiss(address challenger) internal {
        missCount += 1;
        missCountThisWeek += 1;
        lastChallenger = challenger;
        emit MissLogged(challenger, lastReleaseWeek, missCountThisWeek);
        if (missCountThisWeek >= 2) {
            _slash(challenger);
        }
    }

    // --- Weekly release ---------------------------------------------------

    /// @notice Advance the release cursor by one week, paying the replicator
    ///         their weekly fee. Anyone can call (stateless poke). Reverts if
    ///         the week hasn't elapsed, if all weeks are paid, or if the
    ///         contract has been slashed.
    /// @dev Payment is UNCONDITIONAL (no per-week liveness gate). A single
    ///      miss is a warning; a second miss within the same week triggers
    ///      _slash() immediately inside respond()/expireChallenge(), which
    ///      moves the contract to Status.Slashed and this function reverts
    ///      thereafter via the inStatus(Active) modifier. See the DESIGN
    ///      NOTE at the top of the contract.
    function releaseWeekly() external inStatus(Status.Active) {
        if (lastReleaseWeek >= weeksInDuration) revert AllWeeksReleased();
        uint256 weekEnd = startTime + ((lastReleaseWeek + 1) * WEEK_SECONDS);
        if (block.timestamp < weekEnd) revert NoWeeklyReleaseReady();

        // Reset the per-week miss counter at week boundary.
        uint256 newWeek = lastReleaseWeek + 1;
        lastReleaseWeek = newWeek;
        missCountThisWeek = 0;

        // Pay replicator weekly fee. Per the DESIGN NOTE above, a single
        // miss earlier in the week is warning-only and does NOT block
        // payment; two misses would have already slashed the contract and
        // moved it out of Active, so reaching this line implies at most
        // one in-week miss.
        token.safeTransfer(replicator, weeklyFee);
        emit WeeklyReleased(newWeek, weeklyFee);

        // Mark completion when all weeks have been released.
        if (newWeek >= weeksInDuration) {
            status = Status.Completed;
            emit PinCompleted(totalFee);
        }
    }

    /// @notice Replicator reclaims their bond after normal completion.
    /// @dev Only callable in Status.Completed; Slashed contracts already
    ///      disbursed the bond inside _slash(). Idempotent via the
    ///      bondWithdrawn flag so a replicator cannot drain the bond
    ///      twice even if a token's nonstandard hook re-enters this
    ///      function (SafeERC20 uses standard transfer which does not
    ///      give call-back opportunities, but the flag is belt-and-
    ///      braces). The refund uses weeklyFee × weeksInDuration dust
    ///      mathematics accounting: if weeklyFee × weeksInDuration <
    ///      totalFee (integer-division truncation), the stranded dust
    ///      stays in the contract forever — withdrawBond deliberately
    ///      does NOT sweep it because the dust is, in the unslashed
    ///      happy path, owed to neither seller nor replicator per the
    ///      terms (fees are quoted per-week, weeklyFee rounded down).
    ///      Upstream UIs should size totalFee as a multiple of
    ///      weeksInDuration to avoid any dust at all.
    function withdrawBond() external onlyReplicator inStatus(Status.Completed) {
        if (bondWithdrawn) revert BondAlreadyWithdrawn();
        bondWithdrawn = true;
        token.safeTransfer(replicator, bondAmount);
        emit BondWithdrawn(replicator, bondAmount);
    }

    // --- Slashing ---------------------------------------------------------

    /// @dev Slash the bond: 10% bounty to the last challenger (if any), the
    ///      remainder refunded to the seller along with all unreleased weekly
    ///      fees. Status → Slashed.
    /// @dev DUST-SAFE MATH: `weeklyFee = totalFee / weeksInDuration` truncates,
    ///      so `unreleasedWeeks * weeklyFee` would strand up to
    ///      `weeksInDuration - 1` wei in the contract after a slash. Instead
    ///      we compute the refund as `totalFee - alreadyReleased` where
    ///      `alreadyReleased = lastReleaseWeek * weeklyFee` is the exact
    ///      amount paid out so far. Since every releaseWeekly transfers
    ///      exactly `weeklyFee`, that subtraction captures the unreleased
    ///      balance including any truncation dust, so the seller receives
    ///      every token left in the fee pot.
    function _slash(address challenger) internal {
        // Exact amount already paid out via weekly releases = lastReleaseWeek
        // transfers of exactly weeklyFee each. The remainder of totalFee
        // (naturally including the integer-division dust) refunds to seller.
        uint256 alreadyReleased = lastReleaseWeek * weeklyFee;
        uint256 refundFees = totalFee - alreadyReleased;

        uint256 bounty = (bondAmount * BOUNTY_BPS) / 10_000;
        uint256 sellerShareOfBond = bondAmount - bounty;
        uint256 totalToSeller = refundFees + sellerShareOfBond;

        slashedAmount = bondAmount;
        status = Status.Slashed;

        if (bounty > 0 && challenger != address(0)) {
            token.safeTransfer(challenger, bounty);
        }
        if (totalToSeller > 0) {
            token.safeTransfer(seller, totalToSeller);
        }

        emit BondSlashed(bondAmount, totalToSeller, bounty, challenger);
    }

    // --- View functions ---------------------------------------------------

    /// @notice Composite status snapshot for off-chain monitors.
    function getPinStatus()
        external
        view
        returns (
            Status _status,
            uint256 _lastReleaseWeek,
            uint256 _missCount,
            uint256 _missCountThisWeek,
            uint256 _slashedAmount,
            uint256 _endTime
        )
    {
        return (status, lastReleaseWeek, missCount, missCountThisWeek, slashedAmount, endTime);
    }

    /// @notice Per-replicator tally for reputation subsystems.
    function getReplicatorStats()
        external
        view
        returns (uint256 _totalFee, uint256 _bondAmount, uint256 _missCount, Status _status)
    {
        return (totalFee, bondAmount, missCount, status);
    }

    function getMissCount() external view returns (uint256) {
        return missCount;
    }

    function getSlashedAmount() external view returns (uint256) {
        return slashedAmount;
    }

    /// @notice Whether a challenge is currently outstanding.
    function hasOpenChallenge() external view returns (bool) {
        return currentChallenge.open;
    }
}
