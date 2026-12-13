// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Test helper: builds a file's Merkle tree level by level, as the
///         escrow's ContentProof.verify and diststore's ContentRoot read it
///         (256-byte leaves hashed keccak256(0x00 || leaf), nodes
///         keccak256(0x01 || left || right), an odd level's last node carried
///         up), so the tests answer challenges from content they hold.
library ContentTree {
    uint256 internal constant LEAF = 256;

    /// @notice n bytes of the pattern diststore's content proof test uses.
    function pattern(uint256 n) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            b[i] = bytes1(uint8(i % 251));
        }
    }

    function leafAt(bytes memory c, uint256 i) internal pure returns (bytes memory l) {
        uint256 s = i * LEAF;
        uint256 e = s + LEAF;
        if (e > c.length) e = c.length;
        l = new bytes(e - s);
        for (uint256 k = 0; k < l.length; k++) {
            l[k] = c[s + k];
        }
    }

    function _leaves(bytes memory c) private pure returns (bytes32[] memory h) {
        h = new bytes32[]((c.length + LEAF - 1) / LEAF);
        for (uint256 i = 0; i < h.length; i++) {
            h[i] = keccak256(abi.encodePacked(bytes1(0x00), leafAt(c, i)));
        }
    }

    function _up(bytes32[] memory lv) private pure returns (bytes32[] memory nx) {
        nx = new bytes32[]((lv.length + 1) / 2);
        for (uint256 i = 0; i < nx.length; i++) {
            nx[i] = 2 * i + 1 < lv.length ? keccak256(abi.encodePacked(bytes1(0x01), lv[2 * i], lv[2 * i + 1])) : lv[2 * i];
        }
    }

    function root(bytes memory c) internal pure returns (bytes32) {
        bytes32[] memory lv = _leaves(c);
        while (lv.length > 1) lv = _up(lv);
        return lv[0];
    }

    /// @notice Leaf index of c and its siblings from the leaf's level up.
    function proof(bytes memory c, uint256 index) internal pure returns (bytes memory leaf, bytes32[] memory path) {
        bytes32[] memory lv = _leaves(c);
        bytes32[] memory tmp = new bytes32[](64);
        uint256 p;
        uint256 i = index;
        while (lv.length > 1) {
            if (i & 1 == 1) tmp[p++] = lv[i - 1];
            else if (i + 1 < lv.length) tmp[p++] = lv[i + 1];
            lv = _up(lv);
            i >>= 1;
        }
        path = new bytes32[](p);
        for (uint256 k = 0; k < p; k++) {
            path[k] = tmp[k];
        }
        leaf = leafAt(c, index);
    }
}
