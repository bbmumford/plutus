// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PlutusStorageEscrow} from "../PlutusStorageEscrow.sol";
import {ProtocolRegistry} from "../ProtocolRegistry.sol";
import {MockERC20} from "./PlutusStorageEscrow.t.sol";
import {ContentTree} from "./ContentTree.sol";

/// @notice An attacker who holds nothing opens challenges against an honest
///         replicator that holds the whole file. It reaches the escrow only
///         through its external ABI, in whichever challenge form the escrow
///         offers, so a challenge carrying a hash the content cannot produce
///         is tried wherever the escrow accepts one.
contract PlutusStorageEscrowMadeUpChallengeTest is Test {
    MockERC20 token;
    ProtocolRegistry prc;
    address seller = address(0x2222);
    address replicator = address(0x3333);
    address attacker = address(0x6666);
    uint256 constant FEE = 7_000_000;
    bytes content;

    function setUp() public {
        token = new MockERC20();
        prc = new ProtocolRegistry(address(0x1111), 100, 25, bytes32(uint256(0xdeadbeef)), bytes32(0), new bytes32[](0));
        token.mint(seller, FEE);
        token.mint(replicator, FEE);
        content = ContentTree.pattern(4 * ContentTree.LEAF + 100);
    }

    /// @dev Deploys the escrow in whichever constructor form it takes: the
    ///      form without a committed file first (it reverts on an escrow
    ///      that needs one, since its arguments are too short), then the
    ///      form with the payer and the file's root and size.
    function _deploy() internal returns (address e) {
        e = _create(abi.encode(
            address(prc), address(token), seller, replicator, keccak256("bafy-made-up"),
            7 * 7 days, uint256(3), FEE, block.timestamp + 7 days
        ));
        if (e == address(0)) {
            e = _create(abi.encode(
                address(prc), address(token), seller, seller, replicator, keccak256("bafy-made-up"),
                7 * 7 days, uint256(3), FEE, block.timestamp + 7 days, ContentTree.root(content), content.length
            ));
        }
        require(e != address(0), "escrow not deployed");
        vm.startPrank(replicator);
        token.approve(e, FEE / 10);
        (bool ok,) = e.call(abi.encodeWithSignature("bondReplicator()"));
        vm.stopPrank();
        require(ok, "bond");
    }

    function _create(bytes memory args) internal returns (address e) {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(seller);
        token.approve(predicted, FEE);
        bytes memory init = abi.encodePacked(type(PlutusStorageEscrow).creationCode, args);
        assembly {
            e := create(0, add(init, 0x20), mload(init))
        }
    }

    /// @dev The replicator answers whatever challenge is open from the
    ///      content it holds, in the form the escrow takes.
    function _answer(address e, bytes32 nonce) internal {
        (bool leafForm, bytes memory r) = e.staticcall(abi.encodeWithSignature("challengeLeaf()"));
        vm.prank(replicator);
        if (leafForm) {
            (, uint256 index) = abi.decode(r, (bool, uint256));
            (bytes memory leaf, bytes32[] memory path) = ContentTree.proof(content, index);
            (bool ok,) = e.call(abi.encodeWithSignature("respond(uint256,bytes,bytes32[])", index, leaf, path));
            ok;
        } else {
            (bool ok,) = e.call(abi.encodeWithSignature("respond(bytes32)", keccak256(abi.encodePacked(content, nonce))));
            ok;
        }
    }

    function testAMadeUpChallengeCannotSlash() public {
        address e = _deploy();
        for (uint256 round = 0; round < 2; round++) {
            bytes32 nonce = keccak256(abi.encode("nonce", round));
            vm.startPrank(attacker);
            (bool withHash,) =
                e.call(abi.encodeWithSignature("openChallenge(bytes32,bytes32)", nonce, keccak256(abi.encode("made up", round))));
            if (!withHash) {
                (bool opened,) = e.call(abi.encodeWithSignature("openChallenge()"));
                require(opened, "no challenge form accepted");
            }
            vm.stopPrank();
            uint256 seedBlock = block.number + 1;
            vm.roll(block.number + 2);
            vm.setBlockhash(seedBlock, keccak256(abi.encode("seed", round)));
            _answer(e, nonce);
            vm.warp(vm.getBlockTimestamp() + 25 hours);
            (bool expired,) = e.call(abi.encodeWithSignature("expireChallenge()"));
            expired;
        }
        (, bytes memory st) = e.staticcall(abi.encodeWithSignature("status()"));
        (, bytes memory misses) = e.staticcall(abi.encodeWithSignature("missCount()"));
        assertEq(abi.decode(st, (uint8)), 1, "a challenge the held content could not answer slashed the bond");
        assertEq(abi.decode(misses, (uint256)), 0, "a challenge the held content could not answer logged a miss");
    }
}
