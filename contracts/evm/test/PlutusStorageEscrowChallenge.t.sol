// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PlutusStorageEscrow} from "../PlutusStorageEscrow.sol";
import {StorageChallenge} from "../libraries/StorageChallenge.sol";
import {ProtocolRegistry} from "../ProtocolRegistry.sol";
import {ContentProof} from "../libraries/ContentProof.sol";
import {MockERC20} from "./PlutusStorageEscrow.t.sol";
import {ContentTree} from "./ContentTree.sol";

/// @notice Exposes ContentProof.verify with calldata arguments.
contract ContentProofHarness {
    function verify(bytes32 root, uint256 size, uint256 index, bytes calldata leaf, bytes32[] calldata proof)
        external
        pure
        returns (bool)
    {
        return ContentProof.verify(root, size, 256, index, leaf, proof);
    }
}

contract PlutusStorageEscrowChallengeTest is Test {
    MockERC20 token;
    ProtocolRegistry prc;
    address seller = address(0x2222);
    address replicator = address(0x3333);
    address challenger = address(0x4444);
    uint256 constant FEE = 7_000_000;
    bytes content;

    /// diststore's onchain TestContentRootFixedVector pins the same root for
    /// the same 1124 bytes, so the Go tree and this one agree.
    bytes32 constant GO_ROOT = 0x1e174c8a3c89477891dd2256111486c9f950ea622d8d718ea6c11ccb6a39c46f;

    function setUp() public {
        token = new MockERC20();
        prc = new ProtocolRegistry(address(0x1111), 100, 25, bytes32(uint256(0xdeadbeef)), bytes32(0), new bytes32[](0));
        token.mint(seller, FEE * 4);
        token.mint(replicator, FEE);
        content = ContentTree.pattern(4 * ContentTree.LEAF + 100);
    }

    function _deploy(bytes32 root, uint256 size) internal returns (PlutusStorageEscrow e) {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(seller);
        token.approve(predicted, FEE);
        e = _construct(root, size);
    }

    function _construct(bytes32 root, uint256 size) internal returns (PlutusStorageEscrow) {
        return new PlutusStorageEscrow(
            address(prc), address(token), seller, seller, replicator, keccak256("bafy"), 7 * 7 days, 3, FEE,
            block.timestamp + 7 days, root, size
        );
    }

    function _active() internal returns (PlutusStorageEscrow e) {
        e = _deploy(ContentTree.root(content), content.length);
        vm.startPrank(replicator);
        token.approve(address(e), e.bondAmount());
        e.bondReplicator();
        vm.stopPrank();
    }

    function _seed(PlutusStorageEscrow e) internal view returns (uint256 seedBlock, uint256 openedAt) {
        (, seedBlock, openedAt,) = e.currentChallenge();
    }

    function testTheGoTreeAgrees() public view {
        assertEq(ContentTree.root(content), GO_ROOT);
    }

    function testZeroContentIsRefused() public {
        vm.expectRevert(PlutusStorageEscrow.ZeroContent.selector);
        _construct(bytes32(0), content.length);
        vm.expectRevert(PlutusStorageEscrow.ZeroContent.selector);
        _construct(ContentTree.root(content), 0);
    }

    /// The leaf comes from the hash of the block after the one the challenge
    /// opened in, so nobody knows it when the challenge opens. Block numbers
    /// are literals: under via_ir a block.number held in a local is read
    /// again after vm.roll.
    function testTheLeafWaitsForTheNextBlock() public {
        PlutusStorageEscrow e = _active();
        uint256 opened = 100;
        vm.roll(opened);
        vm.prank(challenger);
        e.openChallenge();
        (uint256 seedBlock,) = _seed(e);
        assertEq(seedBlock, opened + 1);
        (bool ready,,) = e.challengeLeaf();
        assertFalse(ready);
        vm.roll(opened + 1);
        (ready,,) = e.challengeLeaf();
        assertFalse(ready);
        (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, 0);
        vm.prank(replicator);
        vm.expectRevert(StorageChallenge.ChallengeNotReady.selector);
        e.respond(0, leaf, path);
        vm.roll(opened + 2);
        vm.setBlockhash(opened + 1, keccak256("seed"));
        uint256 index;
        (ready, index,) = e.challengeLeaf();
        assertTrue(ready);
        (leaf, path) = ContentTree.proof(content, index);
        vm.prank(replicator);
        e.respond(index, leaf, path);
        assertFalse(e.hasOpenChallenge());
        assertEq(e.missCount(), 0);
    }

    /// A seed whose hash the EVM no longer serves moves to the next block; a
    /// live one cannot be moved, and the response window stays where it was.
    function testAReseedNeedsTheSeedPastTheHorizon() public {
        PlutusStorageEscrow e = _active();
        vm.prank(challenger);
        e.openChallenge();
        (uint256 seedBlock, uint256 openedAt) = _seed(e);
        vm.roll(seedBlock + 256);
        (,, bool stale) = e.challengeLeaf();
        assertFalse(stale);
        vm.expectRevert(StorageChallenge.ChallengeSeedLive.selector);
        e.reseedChallenge();
        vm.roll(seedBlock + 257);
        (bool early,, bool staleNow) = e.challengeLeaf();
        assertFalse(early);
        assertTrue(staleNow);
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        e.reseedChallenge();
        (uint256 moved, uint256 openedAfter) = _seed(e);
        assertEq(moved, seedBlock + 258);
        assertEq(openedAfter, openedAt);
        vm.roll(moved + 1);
        vm.setBlockhash(moved, keccak256("reseeded"));
        (bool ready, uint256 index,) = e.challengeLeaf();
        assertTrue(ready);
        (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, index);
        vm.prank(replicator);
        e.respond(index, leaf, path);
        assertEq(e.missCount(), 0);
    }

    /// An answer built for another leaf reverts and logs nothing: a reseed
    /// landing while it was pending moved the leaf under it.
    function testAnAnswerForAMovedLeafReverts() public {
        PlutusStorageEscrow e = _active();
        vm.prank(challenger);
        e.openChallenge();
        (uint256 seedBlock,) = _seed(e);
        vm.roll(seedBlock + 1);
        vm.setBlockhash(seedBlock, keccak256("seed"));
        (, uint256 index,) = e.challengeLeaf();
        uint256 other = (index + 1) % 5;
        (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, other);
        vm.prank(replicator);
        vm.expectRevert(StorageChallenge.ChallengeLeafMoved.selector);
        e.respond(other, leaf, path);
        assertTrue(e.hasOpenChallenge());
        assertEq(e.missCount(), 0);
    }

    /// Another leaf's valid proof, sent for the challenged index, is a miss.
    function testALeafFromElsewhereInTheFileIsAMiss() public {
        PlutusStorageEscrow e = _active();
        vm.prank(challenger);
        e.openChallenge();
        (uint256 seedBlock,) = _seed(e);
        vm.roll(seedBlock + 1);
        vm.setBlockhash(seedBlock, keccak256("seed"));
        (, uint256 index,) = e.challengeLeaf();
        (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, (index + 1) % 5);
        vm.prank(replicator);
        e.respond(index, leaf, path);
        assertFalse(e.hasOpenChallenge());
        assertEq(e.missCount(), 1);
    }

    /// The last leaf is the file's short tail, and a proof must use every
    /// sibling it carries and no more.
    function testProofsBindTheLeafItsPlaceAndTheWholePath() public {
        ContentProofHarness h = new ContentProofHarness();
        bytes32 root = ContentTree.root(content);
        for (uint256 i = 0; i < 5; i++) {
            (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, i);
            assertTrue(h.verify(root, content.length, i, leaf, path));
        }
        (bytes memory last, bytes32[] memory lpath) = ContentTree.proof(content, 4);
        assertEq(last.length, 100);
        assertEq(lpath.length, 1);
        assertFalse(h.verify(root, content.length, 5, last, lpath));
        (bytes memory l2, bytes32[] memory p2) = ContentTree.proof(content, 2);
        bytes32[] memory longer = new bytes32[](p2.length + 1);
        for (uint256 k = 0; k < p2.length; k++) {
            longer[k] = p2[k];
        }
        longer[p2.length] = p2[0];
        assertFalse(h.verify(root, content.length, 2, l2, longer));
        bytes32[] memory shorter = new bytes32[](p2.length - 1);
        for (uint256 k = 0; k < shorter.length; k++) {
            shorter[k] = p2[k];
        }
        assertFalse(h.verify(root, content.length, 2, l2, shorter));
        assertFalse(h.verify(root, content.length, 3, l2, p2));
    }

    function testOnlyTheReplicatorAnswers() public {
        PlutusStorageEscrow e = _active();
        vm.prank(challenger);
        e.openChallenge();
        (uint256 seedBlock,) = _seed(e);
        vm.roll(seedBlock + 1);
        vm.setBlockhash(seedBlock, keccak256("seed"));
        (, uint256 index,) = e.challengeLeaf();
        (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, index);
        vm.prank(challenger);
        vm.expectRevert(PlutusStorageEscrow.OnlyReplicator.selector);
        e.respond(index, leaf, path);
    }
}
