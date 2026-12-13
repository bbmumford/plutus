// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {PlutusStorageEscrow} from "../PlutusStorageEscrow.sol";
import {PlutusStorageEscrowFactory} from "../PlutusStorageEscrowFactory.sol";
import {ProtocolRegistry} from "../ProtocolRegistry.sol";
import {MockERC20} from "./PlutusStorageEscrow.t.sol";

contract PlutusStorageEscrowFactoryTest is Test {
    MockERC20 token;
    ProtocolRegistry prc;
    PlutusStorageEscrowFactory factory;

    address maintainer = address(0x1111);
    address seller = address(0x2222);
    address replicator1 = address(0x3333);
    address replicator2 = address(0x5555);
    address stranger = address(0x6666);

    uint256 constant FEE = 4_000_000; // per replicator, 4 weeks
    uint256 constant DURATION = 4 * 7 days;
    bytes32 constant CID_HASH = keccak256("bafybeiexampleciddeadbeef");
    bytes32 constant SALT = keccak256("req-1|replicator1");

    bytes32 constant CONTENT_ROOT = keccak256("a file's Merkle root");

    function setUp() public {
        token = new MockERC20();
        prc = new ProtocolRegistry(maintainer, 100, 25, bytes32(uint256(0xdeadbeef)), bytes32(0), new bytes32[](0));
        factory = new PlutusStorageEscrowFactory(address(prc), address(token));
        token.mint(seller, FEE * 10);
        token.mint(replicator1, FEE);
        token.mint(stranger, FEE * 10);
    }

    function _terms(address replicator) internal view returns (PlutusStorageEscrowFactory.PinTerms memory) {
        return PlutusStorageEscrowFactory.PinTerms({
            replicator: replicator,
            cidHash: CID_HASH,
            duration: DURATION,
            replicationFactor: 2,
            feePerReplicator: FEE,
            bondDeadline: block.timestamp + 1 hours,
            contentRoot: CONTENT_ROOT,
            contentSize: 1124
        });
    }

    function _create(address caller, bytes32 salt, address replicator) internal returns (PlutusStorageEscrow) {
        vm.prank(caller);
        return PlutusStorageEscrow(factory.createPin(salt, _terms(replicator)));
    }

    /// The seller's one approval funds each escrow; the escrow is the seller's,
    /// lands at the predicted address, holds exactly its fee, and the factory
    /// keeps neither tokens nor an allowance.
    function testCreatePinFundsTheSellersEscrowAtThePredictedAddress() public {
        vm.prank(seller);
        token.approve(address(factory), FEE * 2);
        address predicted = factory.predictEscrow(seller, SALT, _terms(replicator1));
        PlutusStorageEscrow e = _create(seller, SALT, replicator1);

        assertEq(address(e), predicted);
        assertTrue(factory.isEscrow(address(e)));
        assertEq(e.seller(), seller);
        assertEq(e.replicator(), replicator1);
        assertEq(e.cidHash(), CID_HASH);
        assertEq(e.totalFee(), FEE);
        assertEq(e.duration(), DURATION);
        assertEq(e.contentRoot(), CONTENT_ROOT);
        assertEq(e.contentSize(), 1124);
        assertEq(uint256(e.status()), uint256(PlutusStorageEscrow.Status.Created));
        assertEq(token.balanceOf(address(e)), FEE);
        assertEq(token.balanceOf(seller), FEE * 9);
        assertEq(token.balanceOf(address(factory)), 0);
        assertEq(token.allowance(address(factory), address(e)), 0);
        assertEq(token.allowance(seller, address(factory)), FEE);

        PlutusStorageEscrow e2 = _create(seller, keccak256("req-1|replicator2"), replicator2);
        assertEq(e2.replicator(), replicator2);
        assertTrue(factory.isEscrow(address(e2)));
        assertEq(token.allowance(seller, address(factory)), 0);
    }

    /// A caller pays from its own approval only: a stranger cannot spend the
    /// seller's approval, and an escrow it does fund is the stranger's own.
    function testCreatePinTakesTheFeeOnlyFromTheCaller() public {
        vm.prank(seller);
        token.approve(address(factory), FEE * 2);
        vm.prank(stranger);
        vm.expectRevert();
        factory.createPin(SALT, _terms(replicator1));
        assertEq(token.balanceOf(seller), FEE * 10);

        vm.prank(stranger);
        token.approve(address(factory), FEE);
        PlutusStorageEscrow e = _create(stranger, SALT, replicator1);
        assertEq(e.seller(), stranger);
        assertEq(token.balanceOf(seller), FEE * 10);
    }

    /// The address is bound to the seller and its salt: the same salt gives
    /// two sellers two addresses, and one seller cannot reuse a salt.
    function testEscrowAddressIsBoundToTheSellerAndItsSalt() public {
        assertTrue(
            factory.predictEscrow(seller, SALT, _terms(replicator1))
                != factory.predictEscrow(stranger, SALT, _terms(replicator1))
        );
        vm.prank(seller);
        token.approve(address(factory), FEE * 2);
        _create(seller, SALT, replicator1);
        vm.prank(seller);
        vm.expectRevert(PlutusStorageEscrowFactory.EscrowNotCreated.selector);
        factory.createPin(SALT, _terms(replicator1));
        assertEq(token.balanceOf(seller), FEE * 9);
    }

    /// An escrow the factory made runs the whole lifecycle with the seller,
    /// not the factory, as the party refunds and slashes pay.
    function testAFactoryEscrowPaysTheReplicatorAndRefundsTheSeller() public {
        vm.prank(seller);
        token.approve(address(factory), FEE * 2);
        PlutusStorageEscrow e = _create(seller, SALT, replicator1);
        vm.startPrank(replicator1);
        token.approve(address(e), e.bondAmount());
        e.bondReplicator();
        vm.stopPrank();
        vm.warp(block.timestamp + 7 days);
        e.releaseWeekly();
        assertEq(token.balanceOf(replicator1), FEE - e.bondAmount() + FEE / 4);

        PlutusStorageEscrow unbonded = _create(seller, keccak256("unbonded"), replicator2);
        vm.warp(block.timestamp + 2 hours);
        vm.prank(seller);
        unbonded.refundUnbonded();
        assertEq(token.balanceOf(seller), FEE * 9);
        assertEq(token.balanceOf(address(factory)), 0);
    }

    function testUnapprovedSellerCreatesNothing() public {
        vm.prank(seller);
        vm.expectRevert();
        factory.createPin(SALT, _terms(replicator1));
        assertEq(token.balanceOf(seller), FEE * 10);
    }

    function testConstructorsRefuseZeroAddresses() public {
        vm.expectRevert(PlutusStorageEscrowFactory.ZeroAddress.selector);
        new PlutusStorageEscrowFactory(address(0), address(token));
        vm.expectRevert(PlutusStorageEscrowFactory.ZeroAddress.selector);
        new PlutusStorageEscrowFactory(address(prc), address(0));
        vm.expectRevert(PlutusStorageEscrow.ZeroAddress.selector);
        new PlutusStorageEscrow(
            address(prc), address(token), seller, address(0), replicator1, CID_HASH, DURATION, 2, FEE, block.timestamp,
            keccak256("content"), 1
        );
    }
}
