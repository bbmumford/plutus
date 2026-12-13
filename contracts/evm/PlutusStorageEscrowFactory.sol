// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "./interfaces/IERC20.sol";
import {SafeERC20} from "./libraries/SafeERC20.sol";
import {PlutusStorageEscrow} from "./PlutusStorageEscrow.sol";

/// @title PlutusStorageEscrowFactory
/// @notice Creates and funds one PlutusStorageEscrow per awarded replicator on
///         one chain, bound to one ProtocolRegistry and one payment token.
///         A seller approves this factory for its fees once; each createPin
///         takes one replicator's fee from the caller and funds a new escrow
///         with it, so the caller is always the escrow's seller and no one can
///         spend another seller's approval.
/// @dev NOT AUDITED: it must be audited before any live deployment.
///
/// Why a factory: the escrow's constructor pulls the fee by transferFrom from
/// its payer to its own, not yet existing, address. A seller cannot approve an
/// address before it exists in the same transaction, and a replicator cannot
/// spend the seller's funds. The factory pulls the fee from the seller it was
/// approved by, approves the escrow's CREATE2 address (known before
/// deployment), and deploys it as that escrow's payer.
///
/// Every escrow address is CREATE2-derived from the seller and the seller's
/// salt, so a seller's escrow cannot be front-run onto another address, and
/// replicators read isEscrow to know an awarded address is genuine escrow code
/// before they approve it to take their bond.
contract PlutusStorageEscrowFactory {
    using SafeERC20 for IERC20;

    /// @notice One escrow's terms, as its constructor takes them after the
    ///         registry, token, seller and payer. All fields are static, so the
    ///         struct ABI-encodes exactly as the fields would one by one.
    struct PinTerms {
        address replicator;
        bytes32 cidHash;
        uint256 duration;
        uint256 replicationFactor;
        uint256 feePerReplicator;
        uint256 bondDeadline;
        bytes32 contentRoot;
        uint256 contentSize;
    }

    address public immutable prc;
    IERC20 public immutable token;

    /// @notice True for every escrow this factory created.
    mapping(address => bool) public isEscrow;

    event EscrowCreated(
        address indexed seller,
        address indexed replicator,
        bytes32 indexed cidHash,
        address escrow,
        uint256 feePerReplicator
    );

    error ZeroAddress();
    error EscrowNotCreated();
    error EscrowAddressMismatch();
    error AllowanceLeft();

    constructor(address _prc, address _token) {
        if (_prc == address(0) || _token == address(0)) revert ZeroAddress();
        prc = _prc;
        token = IERC20(_token);
    }

    /// @notice The CREATE2 salt this factory uses for seller's salt.
    function escrowSalt(address seller, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(seller, salt));
    }

    /// @notice The escrow's creation code with its constructor arguments.
    function _initCode(address seller, PinTerms calldata t) internal view returns (bytes memory) {
        return abi.encodePacked(
            type(PlutusStorageEscrow).creationCode,
            abi.encode(prc, address(token), seller, address(this), t)
        );
    }

    /// @notice The address createPin will deploy seller's escrow at for salt and t.
    function predictEscrow(address seller, bytes32 salt, PinTerms calldata t) public view returns (address) {
        bytes32 h = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), escrowSalt(seller, salt), keccak256(_initCode(seller, t)))
        );
        return address(uint160(uint256(h)));
    }

    /// @notice Takes t.feePerReplicator from the caller (who must have
    ///         approved this factory), deploys and funds the caller's escrow
    ///         for t.replicator, and records it.
    /// @return escrow The new escrow's address.
    function createPin(bytes32 salt, PinTerms calldata t) external returns (address escrow) {
        address predicted = predictEscrow(msg.sender, salt, t);
        token.safeTransferFrom(msg.sender, address(this), t.feePerReplicator);
        token.safeApprove(predicted, t.feePerReplicator);
        bytes memory init = _initCode(msg.sender, t);
        bytes32 s = escrowSalt(msg.sender, salt);
        assembly {
            escrow := create2(0, add(init, 0x20), mload(init), s)
        }
        if (escrow == address(0)) revert EscrowNotCreated();
        if (escrow != predicted) revert EscrowAddressMismatch();
        // The escrow's constructor took exactly the fee (its fee-on-transfer
        // guard), so no allowance to it may remain.
        if (token.allowance(address(this), escrow) != 0) revert AllowanceLeft();
        isEscrow[escrow] = true;
        emit EscrowCreated(msg.sender, t.replicator, t.cidHash, escrow, t.feePerReplicator);
    }
}
