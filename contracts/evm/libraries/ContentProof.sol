// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ContentProof
/// @notice Checks one leaf of a stored file against the file's Merkle root.
/// @dev The file is cut into leafSize-byte leaves, the last one shorter when
///      the size is not a multiple. A leaf hashes as keccak256(0x00 || leaf),
///      an inner node as keccak256(0x01 || left || right), so no leaf can pass
///      for a node; a level with an odd count carries its last node up
///      unchanged. diststore's onchain ContentRoot and ContentProof build the
///      same tree off chain, and PlutusStorageEscrow checks its challenges'
///      answers with verify.
library ContentProof {
    /// @notice The number of leaves a size-byte file has.
    function leafCount(uint256 size, uint256 leafSize) internal pure returns (uint256) {
        return (size + leafSize - 1) / leafSize;
    }

    /// @notice Whether leaf is the index-th leaf of the size-byte file whose
    ///         tree has root, as proof (the siblings from the leaf's level
    ///         up, skipping levels where the node is carried up) shows.
    function verify(
        bytes32 root,
        uint256 size,
        uint256 leafSize,
        uint256 index,
        bytes calldata leaf,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        uint256 n = leafCount(size, leafSize);
        if (index >= n) return false;
        bytes32 h = keccak256(abi.encodePacked(bytes1(0x00), leaf));
        uint256 p;
        while (n > 1) {
            if (index & 1 == 1) {
                if (p == proof.length) return false;
                h = keccak256(abi.encodePacked(bytes1(0x01), proof[p], h));
                p++;
            } else if (index + 1 < n) {
                if (p == proof.length) return false;
                h = keccak256(abi.encodePacked(bytes1(0x01), h, proof[p]));
                p++;
            }
            index >>= 1;
            n = (n + 1) >> 1;
        }
        return p == proof.length && h == root;
    }
}
