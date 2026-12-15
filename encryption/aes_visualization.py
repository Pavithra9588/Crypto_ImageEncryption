"""Standard-compliant AES-256 block cipher (FIPS 197) for educational step-by-step visualization."""

from typing import List, Dict, Any

SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


def xtime(a: int) -> int:
    """Multiply by x (0x02) in GF(2^8) with irreducible polynomial 0x11B."""
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8)."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = xtime(a)
        b >>= 1
    return res


def bytes_to_matrix(block: bytes) -> List[List[int]]:
    """Convert 16 bytes into a 4x4 column-major AES state matrix."""
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def matrix_to_bytes(matrix: List[List[int]]) -> bytes:
    """Convert a 4x4 column-major AES state matrix back to 16 bytes."""
    out = bytearray(16)
    for r in range(4):
        for c in range(4):
            out[r + 4 * c] = matrix[r][c]
    return bytes(out)


def matrix_to_hex(matrix: List[List[int]]) -> List[List[str]]:
    """Format a 4x4 state matrix as uppercase 2-digit hex strings."""
    return [[f"{cell:02X}" for cell in row] for row in matrix]


def key_expansion_256(key: bytes) -> Dict[str, Any]:
    """Expand a 32-byte (256-bit) key into 15 round keys (60 32-bit words)."""
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    words: List[List[int]] = [list(key[4 * i : 4 * (i + 1)]) for i in range(8)]
    expansion_steps = []

    for i in range(8, 60):
        temp = list(words[i - 1])
        step_info = {"word_index": i, "prev_word": [f"{b:02X}" for b in temp]}

        if i % 8 == 0:
            rotated = temp[1:] + temp[:1]
            subbed = [SBOX[b] for b in rotated]
            rcon_val = RCON[i // 8]
            subbed[0] ^= rcon_val
            step_info["operation"] = "RotWord + SubWord + Rcon"
            step_info["rot_word"] = [f"{b:02X}" for b in rotated]
            step_info["rcon"] = f"{rcon_val:02X}"
            temp = subbed
        elif i % 8 == 4:
            subbed = [SBOX[b] for b in temp]
            step_info["operation"] = "SubWord (AES-256)"
            temp = subbed
        else:
            step_info["operation"] = "XOR with w[i-8]"

        new_word = [words[i - 8][j] ^ temp[j] for j in range(4)]
        words.append(new_word)
        step_info["result_word"] = [f"{b:02X}" for b in new_word]
        if i < 20 or i % 8 == 0:
            expansion_steps.append(step_info)

    round_keys_bytes = [b"".join(bytes(w) for w in words[4 * r : 4 * (r + 1)]) for r in range(15)]
    round_keys_matrices = [matrix_to_hex(bytes_to_matrix(rk)) for rk in round_keys_bytes]

    return {
        "round_keys_bytes": round_keys_bytes,
        "round_keys_hex": round_keys_matrices,
        "expansion_steps": expansion_steps,
    }


def _add_round_key(state: List[List[int]], rk: List[List[int]]) -> List[List[int]]:
    return [[state[r][c] ^ rk[r][c] for c in range(4)] for r in range(4)]


def _sub_bytes(state: List[List[int]]) -> List[List[int]]:
    return [[SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def _inv_sub_bytes(state: List[List[int]]) -> List[List[int]]:
    return [[INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def _shift_rows(state: List[List[int]]) -> List[List[int]]:
    return [state[r][r:] + state[r][:r] for r in range(4)]


def _inv_shift_rows(state: List[List[int]]) -> List[List[int]]:
    return [state[r][-r:] + state[r][:-r] if r > 0 else list(state[r]) for r in range(4)]


def _mix_columns(state: List[List[int]]) -> List[List[int]]:
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        out[0][c] = gf_mul(0x02, s0) ^ gf_mul(0x03, s1) ^ s2 ^ s3
        out[1][c] = s0 ^ gf_mul(0x02, s1) ^ gf_mul(0x03, s2) ^ s3
        out[2][c] = s0 ^ s1 ^ gf_mul(0x02, s2) ^ gf_mul(0x03, s3)
        out[3][c] = gf_mul(0x03, s0) ^ s1 ^ s2 ^ gf_mul(0x02, s3)
    return out


def _inv_mix_columns(state: List[List[int]]) -> List[List[int]]:
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        out[0][c] = gf_mul(0x0E, s0) ^ gf_mul(0x0B, s1) ^ gf_mul(0x0D, s2) ^ gf_mul(0x09, s3)
        out[1][c] = gf_mul(0x09, s0) ^ gf_mul(0x0E, s1) ^ gf_mul(0x0B, s2) ^ gf_mul(0x0D, s3)
        out[2][c] = gf_mul(0x0D, s0) ^ gf_mul(0x09, s1) ^ gf_mul(0x0E, s2) ^ gf_mul(0x0B, s3)
        out[3][c] = gf_mul(0x0B, s0) ^ gf_mul(0x0D, s1) ^ gf_mul(0x09, s2) ^ gf_mul(0x0E, s3)
    return out


def encrypt_block_visual(plaintext_16: bytes, key_32: bytes) -> Dict[str, Any]:
    """Run AES-256 block encryption and capture all 14 rounds for visualization."""
    if len(plaintext_16) != 16:
        raise ValueError("AES block size must be 16 bytes.")

    ke = key_expansion_256(key_32)
    rk_matrices = [bytes_to_matrix(rk) for rk in ke["round_keys_bytes"]]

    state = bytes_to_matrix(plaintext_16)
    initial_state_hex = matrix_to_hex(state)

    # Initial AddRoundKey (Round 0)
    state_after_init = _add_round_key(state, rk_matrices[0])
    rounds = [
        {
            "round": 0,
            "name": "Initial AddRoundKey",
            "before": initial_state_hex,
            "round_key": ke["round_keys_hex"][0],
            "after": matrix_to_hex(state_after_init),
            "steps": [
                {
                    "op": "AddRoundKey",
                    "before": initial_state_hex,
                    "round_key": ke["round_keys_hex"][0],
                    "after": matrix_to_hex(state_after_init),
                }
            ],
        }
    ]

    state = state_after_init
    for rnd in range(1, 15):
        round_before = matrix_to_hex(state)
        s_sub = _sub_bytes(state)
        s_shift = _shift_rows(s_sub)

        steps = [
            {"op": "SubBytes", "before": round_before, "after": matrix_to_hex(s_sub)},
            {"op": "ShiftRows", "before": matrix_to_hex(s_sub), "after": matrix_to_hex(s_shift)},
        ]

        if rnd < 14:
            s_mix = _mix_columns(s_shift)
            steps.append(
                {
                    "op": "MixColumns",
                    "before": matrix_to_hex(s_shift),
                    "after": matrix_to_hex(s_mix),
                    "col0_before": [f"{s_shift[r][0]:02X}" for r in range(4)],
                    "col0_after": [f"{s_mix[r][0]:02X}" for r in range(4)],
                }
            )
            pre_ark = s_mix
        else:
            pre_ark = s_shift

        state = _add_round_key(pre_ark, rk_matrices[rnd])
        steps.append(
            {
                "op": "AddRoundKey",
                "before": matrix_to_hex(pre_ark),
                "round_key": ke["round_keys_hex"][rnd],
                "after": matrix_to_hex(state),
            }
        )

        rounds.append(
            {
                "round": rnd,
                "name": f"Round {rnd}" + (" (Final - No MixColumns)" if rnd == 14 else ""),
                "before": round_before,
                "round_key": ke["round_keys_hex"][rnd],
                "after": matrix_to_hex(state),
                "steps": steps,
            }
        )

    ciphertext = matrix_to_bytes(state)
    return {
        "plaintext_hex": plaintext_16.hex().upper(),
        "demo_key_hex": key_32.hex().upper(),
        "ciphertext_hex": ciphertext.hex().upper(),
        "initial_state": initial_state_hex,
        "round_keys": ke["round_keys_hex"],
        "key_expansion_steps": ke["expansion_steps"],
        "rounds": rounds,
    }


def decrypt_block_visual(ciphertext_16: bytes, key_32: bytes) -> Dict[str, Any]:
    """Run AES-256 block decryption in reverse order and capture all 14 rounds."""
    if len(ciphertext_16) != 16:
        raise ValueError("AES block size must be 16 bytes.")

    ke = key_expansion_256(key_32)
    rk_matrices = [bytes_to_matrix(rk) for rk in ke["round_keys_bytes"]]

    state = bytes_to_matrix(ciphertext_16)
    init_before = matrix_to_hex(state)
    state = _add_round_key(state, rk_matrices[14])

    rounds = [
        {
            "round": 0,
            "name": "Initial AddRoundKey (Round 14 Key)",
            "before": init_before,
            "round_key": ke["round_keys_hex"][14],
            "after": matrix_to_hex(state),
            "steps": [
                {
                    "op": "AddRoundKey",
                    "before": init_before,
                    "round_key": ke["round_keys_hex"][14],
                    "after": matrix_to_hex(state),
                }
            ],
        }
    ]

    for idx, rnd in enumerate(range(13, -1, -1), start=1):
        round_before = matrix_to_hex(state)
        s_ishift = _inv_shift_rows(state)
        s_isub = _inv_sub_bytes(s_ishift)
        s_ark = _add_round_key(s_isub, rk_matrices[rnd])

        steps = [
            {"op": "InvShiftRows", "before": round_before, "after": matrix_to_hex(s_ishift)},
            {"op": "InvSubBytes", "before": matrix_to_hex(s_ishift), "after": matrix_to_hex(s_isub)},
            {
                "op": "AddRoundKey",
                "before": matrix_to_hex(s_isub),
                "round_key": ke["round_keys_hex"][rnd],
                "after": matrix_to_hex(s_ark),
            },
        ]

        if rnd > 0:
            state = _inv_mix_columns(s_ark)
            steps.append(
                {
                    "op": "InvMixColumns",
                    "before": matrix_to_hex(s_ark),
                    "after": matrix_to_hex(state),
                }
            )
        else:
            state = s_ark

        rounds.append(
            {
                "round": idx,
                "name": f"Inverse Round {idx}" + (" (Final - No InvMixColumns)" if rnd == 0 else ""),
                "before": round_before,
                "round_key": ke["round_keys_hex"][rnd],
                "after": matrix_to_hex(state),
                "steps": steps,
            }
        )

    plaintext = matrix_to_bytes(state)
    return {
        "ciphertext_hex": ciphertext_16.hex().upper(),
        "plaintext_hex": plaintext.hex().upper(),
        "rounds": rounds,
    }
