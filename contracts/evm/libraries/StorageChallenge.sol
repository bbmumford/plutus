// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ContentProof} from "./ContentProof.sol";

/// @title StorageChallenge
/// @notice The storage escrow's challenge: at most one open at a time, naming
///         no hash. The challenged leaf of the committed file comes from the
///         hash of the block after the one the challenge opened in, so no
///         challenger can pick it, and every challenge names a leaf of the
///         file the replicator checked it holds before it bonded.
/// @dev PlutusStorageEscrow keeps one Challenge in storage and calls these
///      functions from its openChallenge, challengeLeaf, reseedChallenge,
///      respond and expireChallenge; they read blockhash and address(this)
///      in the escrow's own frame (internal library code runs inlined).
library StorageChallenge {
    /// @dev The replicator's response window from the challenge's opening.
    uint256 internal constant WINDOW_SECONDS = 24 hours;

    /// @dev The EVM serves only the last 256 block hashes.
    uint256 internal constant BLOCKHASH_HORIZON = 256;

    struct Challenge {
        address challenger;
        uint256 seedBlock;     // the block whose hash picks the challenged leaf
        uint256 openedAt;      // wall-clock when the challenge was opened
        bool open;             // true until respond() or expireChallenge() closes it
    }

    error ChallengeAlreadyOpen();
    error NoOpenChallenge();
    error ChallengeWindowNotExpired();
    error ChallengeWindowClosed();
    error ChallengeNotReady();
    error ChallengeSeedLive();
    error ChallengeLeafMoved();

    /// @notice Opens a challenge for challenger, seeded by the next block.
    function open(Challenge storage c, address challenger) internal returns (uint256 seedBlock) {
        if (c.open) revert ChallengeAlreadyOpen();
        seedBlock = block.number + 1;
        c.challenger = challenger;
        c.seedBlock = seedBlock;
        c.openedAt = block.timestamp;
        c.open = true;
    }

    /// @notice The open challenge's leaf of a size-byte file of leafSize-byte
    ///         leaves: ready once its seed block is mined and while that
    ///         block's hash is readable; stale once the hash has left the
    ///         horizon (reseed).
    function leaf(Challenge storage c, uint256 size, uint256 leafSize)
        internal
        view
        returns (bool ready, uint256 index, bool stale)
    {
        if (!c.open) return (false, 0, false);
        uint256 seedBlock = c.seedBlock;
        if (block.number > seedBlock + BLOCKHASH_HORIZON) return (false, 0, true);
        if (block.number <= seedBlock) return (false, 0, false);
        uint256 leaves = ContentProof.leafCount(size, leafSize);
        return (true, uint256(keccak256(abi.encode(blockhash(seedBlock), address(this)))) % leaves, false);
    }

    /// @notice Moves a stale challenge's seed to the next block, leaving its
    ///         response window unchanged.
    function reseed(Challenge storage c, uint256 size, uint256 leafSize) internal returns (uint256 seedBlock) {
        if (!c.open) revert NoOpenChallenge();
        (,, bool stale) = leaf(c, size, leafSize);
        if (!stale) revert ChallengeSeedLive();
        seedBlock = block.number + 1;
        c.seedBlock = seedBlock;
    }

    /// @notice Closes the open challenge with an answer for leaf index and
    ///         reports whether proof shows leafBytes is that leaf of the file
    ///         committed as root and size.
    /// @dev An answer naming another index reverts instead of counting as a
    ///      miss: a reseed that lands while the answer is pending moves the
    ///      leaf, and that answer was right for the leaf it was built for.
    function answer(
        Challenge storage c,
        bytes32 root,
        uint256 size,
        uint256 leafSize,
        uint256 index,
        bytes calldata leafBytes,
        bytes32[] calldata proof
    ) internal returns (address challenger, bool ok) {
        if (!c.open) revert NoOpenChallenge();
        if (block.timestamp > c.openedAt + WINDOW_SECONDS) revert ChallengeWindowClosed();
        (bool ready, uint256 want,) = leaf(c, size, leafSize);
        if (!ready) revert ChallengeNotReady();
        if (index != want) revert ChallengeLeafMoved();
        ok = ContentProof.verify(root, size, leafSize, index, leafBytes, proof);
        challenger = c.challenger;
        delete c.challenger;
        delete c.seedBlock;
        delete c.openedAt;
        delete c.open;
    }

    /// @notice Closes an open challenge whose response window has passed.
    function expire(Challenge storage c) internal returns (address challenger) {
        if (!c.open) revert NoOpenChallenge();
        if (block.timestamp <= c.openedAt + WINDOW_SECONDS) revert ChallengeWindowNotExpired();
        challenger = c.challenger;
        delete c.challenger;
        delete c.seedBlock;
        delete c.openedAt;
        delete c.open;
    }
}
