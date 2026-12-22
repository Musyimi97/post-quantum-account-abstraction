// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

/// @title SLH-DSA / SPHINCS+-SHA2-128s-simple on-chain verifier
/// @notice Stateless signature verification, ported line-for-line from the
///         SPHINCS+ reference C (`thash_sha2_simple`, SHA-256 only). The one
///         primitive is SHA-256 via the EVM precompile (0x02).
/// @dev Parameter set SLH-DSA-SHA2-128s: n=16, h=63, d=7, h'=9, a=12, k=14,
///      w=16, len=35. Correctness is pinned to a real reference vector in the
///      test suite (returns true for it, false for any tampered byte).
library SLHDSA_SHA2_128s {
    // ---- parameters ----
    uint256 internal constant N = 16;
    uint256 internal constant WOTS_W = 16;
    uint256 internal constant WOTS_LOGW = 4;
    uint256 internal constant WOTS_LEN1 = 32; // 8*N/logw
    uint256 internal constant WOTS_LEN2 = 3;
    uint256 internal constant WOTS_LEN = 35; // len1+len2
    uint256 internal constant WOTS_BYTES = 560; // len*N
    uint256 internal constant FORS_HEIGHT = 12;
    uint256 internal constant FORS_TREES = 14;
    uint256 internal constant FORS_MSG_BYTES = 21; // (h*k+7)/8
    uint256 internal constant FORS_BYTES = 2912; // (a+1)*k*N
    uint256 internal constant D = 7;
    uint256 internal constant TREE_HEIGHT = 9; // h/d
    uint256 internal constant SIG_BYTES = 7856;
    uint256 internal constant PK_BYTES = 32; // 2N
    uint256 internal constant ADDR_C = 22; // compressed SHA-2 address

    // digest split
    uint256 internal constant DGST_BYTES = 30;
    uint256 internal constant TREE_BYTES = 7; // ceil(h'*(d-1)/8) = ceil(54/8)
    uint256 internal constant LEAF_BYTES = 2; // ceil(h'/8)
    uint256 internal constant TREE_BITS = 54;
    uint256 internal constant LEAF_BITS = 9;

    // address types
    uint8 internal constant ADDR_WOTS = 0;
    uint8 internal constant ADDR_WOTSPK = 1;
    uint8 internal constant ADDR_HASHTREE = 2;
    uint8 internal constant ADDR_FORSTREE = 3;
    uint8 internal constant ADDR_FORSPK = 4;

    // ============================================================
    //                         public API
    // ============================================================

    /// @param pk  32-byte public key: pubSeed(16) || pubRoot(16)
    /// @param message arbitrary message
    /// @param sig 7856-byte SPHINCS+ signature
    function verify(bytes memory pk, bytes memory message, bytes memory sig) internal view returns (bool) {
        if (pk.length != PK_BYTES || sig.length != SIG_BYTES) return false;

        bytes memory pubSeed = _slice(pk, 0, N);
        bytes16 pubRoot = _get16(pk, N);
        // precomputed first SHA-256 block: pubSeed(16) || zeros(48)
        bytes memory ctxBlock = new bytes(64);
        for (uint256 i; i < N; i++) {
            ctxBlock[i] = pubSeed[i];
        }

        // --- hash_message: derive mhash, tree, leaf index ---
        bytes memory R = _slice(sig, 0, N);
        (bytes memory mhash, uint64 tree, uint32 leafIdx) = _hashMessage(R, pk, message, pubSeed);

        uint256 off = N; // signature read cursor (past R)

        // --- FORS ---
        // wotsAddr carries (layer=0, tree, keypair=leafIdx); fors copies it
        bytes memory wotsAddr = new bytes(ADDR_C);
        _setType(wotsAddr, ADDR_WOTS);
        _setTree(wotsAddr, tree);
        _setKeypair(wotsAddr, leafIdx);

        bytes16 root = _forsPkFromSig(sig, off, mhash, ctxBlock, wotsAddr);
        off += FORS_BYTES;

        // --- hypertree ---
        bytes memory treeAddr = new bytes(ADDR_C);
        _setType(treeAddr, ADDR_HASHTREE);
        bytes memory wotsPkAddr = new bytes(ADDR_C);
        _setType(wotsPkAddr, ADDR_WOTSPK);

        for (uint256 layer; layer < D; layer++) {
            _setLayer(treeAddr, uint8(layer));
            _setTree(treeAddr, tree);

            _copySubtree(wotsAddr, treeAddr); // copies bytes[0..8], keeps wots type
            _setKeypair(wotsAddr, leafIdx);

            _copyKeypair(wotsPkAddr, wotsAddr); // bytes[0..8],[12],[13], keeps wotspk type

            bytes memory wotsPk = _wotsPkFromSig(sig, off, abi.encodePacked(root), ctxBlock, wotsAddr);
            off += WOTS_BYTES;

            bytes16 leaf = _thash(ctxBlock, wotsPkAddr, wotsPk);

            root = _computeRoot(leaf, leafIdx, 0, sig, off, TREE_HEIGHT, ctxBlock, treeAddr);
            off += TREE_HEIGHT * N;

            leafIdx = uint32(tree & 0x1ff); // 2^TREE_HEIGHT - 1 (h'=9)
            tree = tree >> TREE_HEIGHT;
        }

        return root == pubRoot;
    }

    // ============================================================
    //                    tweakable hash (simple)
    // ============================================================

    /// thash = Trunc16( SHA256( pubSeed || zeros(48) || ADRSc(22) || in ) )
    /// @dev Assembles the input into a reused scratch region (free pointer not
    ///      bumped) and calls the SHA-256 precompile directly, so ~2000 calls
    ///      don't pay for ever-growing memory allocation.
    function _thash(bytes memory ctxBlock, bytes memory addr, bytes memory inb) private view returns (bytes16 out) {
        assembly {
            let p := mload(0x40)
            let n := mload(ctxBlock)
            mcopy(p, add(ctxBlock, 0x20), n)
            let l := mload(addr)
            mcopy(add(p, n), add(addr, 0x20), l)
            n := add(n, l)
            l := mload(inb)
            mcopy(add(p, n), add(inb, 0x20), l)
            n := add(n, l)
            let outp := add(p, n)
            if iszero(staticcall(gas(), 0x02, p, n, outp, 0x20)) { revert(0, 0) }
            // keep the high 16 bytes (Trunc_16), zero the low 16
            out := and(mload(outp), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
        }
    }

    // ============================================================
    //                        hash_message
    // ============================================================

    function _hashMessage(bytes memory R, bytes memory pk, bytes memory message, bytes memory pubSeed)
        private
        pure
        returns (bytes memory mhash, uint64 tree, uint32 leafIdx)
    {
        // seedHash = SHA256(R || pk || M)
        bytes32 seedHash = sha256(bytes.concat(R, pk, message));
        // seed = R(16) || pubSeed(16) || seedHash(32)  (64 bytes)
        bytes memory seed = bytes.concat(R, pubSeed, seedHash);
        // MGF1-SHA256(seed, 30) == SHA256(seed || 0x00000000)[0:30]
        bytes32 dg = sha256(bytes.concat(seed, bytes4(0)));

        mhash = new bytes(FORS_MSG_BYTES);
        for (uint256 i; i < FORS_MSG_BYTES; i++) {
            mhash[i] = dg[i];
        }

        // tree = BE(dg[21:28]) & mask(54)
        uint64 t;
        for (uint256 i; i < TREE_BYTES; i++) {
            t = (t << 8) | uint8(dg[FORS_MSG_BYTES + i]);
        }
        tree = uint64(t & (type(uint64).max >> (64 - TREE_BITS)));

        // leaf = BE(dg[28:30]) & mask(9)
        uint32 l;
        for (uint256 i; i < LEAF_BYTES; i++) {
            l = (l << 8) | uint8(dg[FORS_MSG_BYTES + TREE_BYTES + i]);
        }
        leafIdx = uint32(l & (type(uint32).max >> (32 - LEAF_BITS)));
    }

    // ============================================================
    //                            FORS
    // ============================================================

    function _forsPkFromSig(
        bytes memory sig,
        uint256 off,
        bytes memory mhash,
        bytes memory ctxBlock,
        bytes memory forsAddr
    ) private view returns (bytes16) {
        bytes memory treeAddr = new bytes(ADDR_C);
        _copyKeypair(treeAddr, forsAddr);
        _setType(treeAddr, ADDR_FORSTREE);
        bytes memory pkAddr = new bytes(ADDR_C);
        _copyKeypair(pkAddr, forsAddr);
        _setType(pkAddr, ADDR_FORSPK);

        bytes memory roots = new bytes(FORS_TREES * N);

        for (uint256 i; i < FORS_TREES; i++) {
            uint32 idx = _forsIndex(mhash, i);
            uint32 idxOffset = uint32(i << FORS_HEIGHT);

            _setTreeHeight(treeAddr, 0);
            _setTreeIndex(treeAddr, idx + idxOffset);

            // leaf = thash(sk)
            bytes16 leaf = _thash(ctxBlock, treeAddr, _slice(sig, off, N));
            off += N;

            bytes16 r = _computeRoot(leaf, idx, idxOffset, sig, off, FORS_HEIGHT, ctxBlock, treeAddr);
            off += FORS_HEIGHT * N;
            _put16(roots, i * N, r);
        }
        return _thash(ctxBlock, pkAddr, roots);
    }

    /// message_to_indices: FORS_HEIGHT bits per tree, LSB-first within the stream
    function _forsIndex(bytes memory m, uint256 treeIdx) private pure returns (uint32) {
        uint32 idx;
        uint256 offset = treeIdx * FORS_HEIGHT;
        for (uint256 j; j < FORS_HEIGHT; j++) {
            uint256 bit = (uint8(m[offset >> 3]) >> (offset & 7)) & 1;
            idx ^= uint32(bit << j);
            offset++;
        }
        return idx;
    }

    // ============================================================
    //                            WOTS+
    // ============================================================

    function _wotsPkFromSig(
        bytes memory sig,
        uint256 off,
        bytes memory message, // n-byte root being signed
        bytes memory ctxBlock,
        bytes memory addr
    ) private view returns (bytes memory) {
        uint8[] memory lengths = _chainLengths(message);
        bytes memory pk = new bytes(WOTS_BYTES);
        for (uint256 i; i < WOTS_LEN; i++) {
            _setChain(addr, uint32(i));
            bytes16 outv = _genChain(_get16(sig, off + i * N), lengths[i], ctxBlock, addr);
            _put16(pk, i * N, outv);
        }
        return pk;
    }

    function _genChain(bytes16 inv, uint8 start, bytes memory ctxBlock, bytes memory addr)
        private
        view
        returns (bytes16)
    {
        bytes16 outv = inv;
        // reference gen_chain stops at i < start+steps = W-1 (hash-from positions d..W-2)
        for (uint256 i = start; i + 1 < WOTS_W; i++) {
            _setHash(addr, uint32(i));
            outv = _thash(ctxBlock, addr, abi.encodePacked(outv));
        }
        return outv;
    }

    function _chainLengths(bytes memory msg16) private pure returns (uint8[] memory) {
        uint8[] memory lengths = new uint8[](WOTS_LEN);
        _baseW(lengths, 0, WOTS_LEN1, msg16);
        // checksum
        uint256 csum;
        for (uint256 i; i < WOTS_LEN1; i++) {
            csum += (WOTS_W - 1) - lengths[i];
        }
        csum = csum << ((8 - ((WOTS_LEN2 * WOTS_LOGW) % 8)) % 8); // <<4
        bytes memory csumBytes = new bytes(2); // (len2*logw+7)/8 = 2
        csumBytes[0] = bytes1(uint8(csum >> 8));
        csumBytes[1] = bytes1(uint8(csum));
        _baseW(lengths, WOTS_LEN1, WOTS_LEN2, csumBytes);
        return lengths;
    }

    /// base_w with logw=4: two nibbles per byte, high nibble first
    function _baseW(uint8[] memory out, uint256 outStart, uint256 outLen, bytes memory input) private pure {
        uint256 inIdx;
        uint256 total;
        uint256 bits;
        for (uint256 consumed; consumed < outLen; consumed++) {
            if (bits == 0) {
                total = uint8(input[inIdx]);
                inIdx++;
                bits = 8;
            }
            bits -= WOTS_LOGW;
            out[outStart + consumed] = uint8((total >> bits) & (WOTS_W - 1));
        }
    }

    // ============================================================
    //                         compute_root
    // ============================================================

    function _computeRoot(
        bytes16 leaf,
        uint32 leafIdx,
        uint32 idxOffset,
        bytes memory sig,
        uint256 authOff,
        uint256 height,
        bytes memory ctxBlock,
        bytes memory addr
    ) private view returns (bytes16) {
        bytes memory buffer = new bytes(2 * N);
        uint256 ap = authOff;
        if (leafIdx & 1 == 1) {
            _put16(buffer, N, leaf);
            _put16(buffer, 0, _get16(sig, ap));
        } else {
            _put16(buffer, 0, leaf);
            _put16(buffer, N, _get16(sig, ap));
        }
        ap += N;

        for (uint256 i; i + 1 < height; i++) {
            leafIdx >>= 1;
            idxOffset >>= 1;
            _setTreeHeight(addr, uint32(i + 1));
            _setTreeIndex(addr, leafIdx + idxOffset);
            if (leafIdx & 1 == 1) {
                bytes16 t = _thash(ctxBlock, addr, buffer);
                _put16(buffer, N, t);
                _put16(buffer, 0, _get16(sig, ap));
            } else {
                bytes16 t = _thash(ctxBlock, addr, buffer);
                _put16(buffer, 0, t);
                _put16(buffer, N, _get16(sig, ap));
            }
            ap += N;
        }
        leafIdx >>= 1;
        idxOffset >>= 1;
        _setTreeHeight(addr, uint32(height));
        _setTreeIndex(addr, leafIdx + idxOffset);
        return _thash(ctxBlock, addr, buffer);
    }

    // ============================================================
    //                     address helpers (22-byte ADRSc)
    //   [0]layer [1..8]tree [9]type [12,13]keypair
    //   [17]chain/treeHeight [18..21]treeIndex [21]hash
    // ============================================================

    function _setLayer(bytes memory a, uint8 v) private pure {
        a[0] = bytes1(v);
    }

    function _setTree(bytes memory a, uint64 v) private pure {
        for (uint256 i; i < 8; i++) {
            a[1 + i] = bytes1(uint8(v >> (8 * (7 - i))));
        }
    }

    function _setType(bytes memory a, uint8 v) private pure {
        a[9] = bytes1(v);
    }

    function _setKeypair(bytes memory a, uint32 kp) private pure {
        a[12] = bytes1(uint8(kp >> 8));
        a[13] = bytes1(uint8(kp));
    }

    function _setChain(bytes memory a, uint32 v) private pure {
        a[17] = bytes1(uint8(v));
    }

    function _setHash(bytes memory a, uint32 v) private pure {
        a[21] = bytes1(uint8(v));
    }

    function _setTreeHeight(bytes memory a, uint32 v) private pure {
        a[17] = bytes1(uint8(v));
    }

    function _setTreeIndex(bytes memory a, uint32 v) private pure {
        a[18] = bytes1(uint8(v >> 24));
        a[19] = bytes1(uint8(v >> 16));
        a[20] = bytes1(uint8(v >> 8));
        a[21] = bytes1(uint8(v));
    }

    /// copy_subtree_addr: layer+tree (bytes [0..8])
    function _copySubtree(bytes memory dst, bytes memory src) private pure {
        for (uint256 i; i < 9; i++) {
            dst[i] = src[i];
        }
    }

    /// copy_keypair_addr: layer+tree ([0..8]) + keypair ([12],[13])
    function _copyKeypair(bytes memory dst, bytes memory src) private pure {
        for (uint256 i; i < 9; i++) {
            dst[i] = src[i];
        }
        dst[12] = src[12];
        dst[13] = src[13];
    }

    // ============================================================
    //                       byte utilities
    // ============================================================

    function _slice(bytes memory b, uint256 off, uint256 len) private pure returns (bytes memory) {
        bytes memory out = new bytes(len);
        for (uint256 i; i < len; i++) {
            out[i] = b[off + i];
        }
        return out;
    }

    function _get16(bytes memory b, uint256 off) private pure returns (bytes16 r) {
        assembly {
            // keep the high 16 bytes clean (low 16 must be zero for a bytes16)
            r := and(mload(add(add(b, 0x20), off)), 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
        }
    }

    function _put16(bytes memory dst, uint256 off, bytes16 v) private pure {
        assembly {
            let p := add(add(dst, 0x20), off)
            // write high 16 bytes (v) while preserving the following 16 bytes
            mstore(p, or(and(mload(p), 0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff), v))
        }
    }
}
