// SPDX-License-Identifier: MIT
// Reference semantics from ETHFALCON @ 5d60fa17f98fc1ca5f1791d9145c5d81a18b6152.
// Copyright (C) 2026 - ZKNOX
// License: This software is licensed under MIT License
// This Code may be reused including this header, license and copyright notice.
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// The above copyright notice and this permission notice shall be included
// in all copies or substantial portions of the Software.
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Fixed-size packed polynomial norm, q=12289, D=6144, limit=34034726.
// Runtime consumes every lane of all 96 words. The range flags are checked
// at the end in revert (a,h), then reject (s2) priority order.
// A valid lane gives Y=D+center(h-a) or D+center(s2) in [0,12288].
// Multiply even and odd base-2^32 digits by their reversed complements.
// Coefficient 7 equals sum(Y*(12288-Y)), hence 16*D^2 minus the norm.
// No carry to this coefficient: 16*12288^2 < 2^32. The 256-bit product
// keeps all coefficients up to and including 7. Nothing depends on the
// higher discarded coefficients. Check the sum of all 64 dot products.
// Assembly comments show minimal numeric pushes and PUSH2 label references.
// ; Pure nonpayable ABI, at least 3076 bytes, extra trailing data allowed.
// 0xc04 CALLDATASIZE LT 0x0 CALLDATALOAD 0xe0 SHR 0x254db0af XOR OR CALLVALUE OR @fail JUMPI
// ; biasD
// 0x4801480148014801480148014801480148014801480148014801480148014801
// ; biasS
// 0x1800180018001800180018001800180018001800180018001800180018001800
// ; t2
// 0x1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe
// ; v
// 0x4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff
// ; high
// 0x8000800080008000800080008000800080008000800080008000800080008000
// ; twoD
// 0x3000300030003000300030003000300030003000300030003000300030003000
// ; m32
// 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff
// ; m64
// 0xffffffffffffffff0000000000000000ffffffffffffffff
// ; even
// 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff
// 0x0
// 0x0
// 0x0
// 0x4
// ; Persistent stack, bottom first: biasD,biasS,t2,v,high,twoD,m32,m64,even,bad,badS,acc,p
// loop: JUMPDEST
// ; a,h flags and W=18433+h-a, range 6145..30721
// DUP1 CALLDATALOAD
// DUP1 DUP1 DUP13 ADD OR
// DUP6 OR
// SWAP5 POP
// DUP2 0x800 ADD CALLDATALOAD
// DUP1 DUP1 DUP14 ADD OR
// DUP7 OR
// SWAP6 POP
// DUP15 ADD SUB
// DUP1 DUP12 ADD DUP11 AND 0xf SHR
// DUP2 DUP14 ADD DUP12 AND 0xf SHR ADD
// 0x3001 MUL SWAP1 SUB
// ; Add complement convolution at coefficient 7
// DUP1 DUP10 SUB
// DUP1 0x20 SHR DUP10 AND SWAP1 DUP10 AND 0x20 SHL OR
// DUP1 0x40 SHR DUP9 AND SWAP1 DUP9 AND 0x40 SHL OR
// DUP1 0x80 SHR SWAP1 0x80 SHL OR
// DUP1 DUP8 AND DUP3 DUP9 AND MUL
// SWAP2 0x10 SHR DUP8 AND SWAP1 0x10 SHR DUP8 AND MUL ADD 0xe0 SHR
// DUP3 ADD
// SWAP2 POP
// ; s2 flag and W=6144+s2, range 6144..18432
// DUP1 0x400 ADD CALLDATALOAD
// DUP1 DUP1 DUP13 ADD OR
// DUP5 OR
// SWAP4 POP
// DUP13 ADD
// DUP1 DUP12 ADD DUP11 AND 0xf SHR
// 0x3001 MUL SWAP1 SUB
// DUP1 DUP10 SUB
// DUP1 0x20 SHR DUP10 AND SWAP1 DUP10 AND 0x20 SHL OR
// DUP1 0x40 SHR DUP9 AND SWAP1 DUP9 AND 0x40 SHL OR
// DUP1 0x80 SHR SWAP1 0x80 SHL OR
// DUP1 DUP8 AND DUP3 DUP9 AND MUL
// SWAP2 0x10 SHR DUP8 AND SWAP1 0x10 SHR DUP8 AND MUL ADD 0xe0 SHR
// DUP3 ADD
// SWAP2 POP
// 0x20 ADD DUP1 0x404 XOR @loop JUMPI
// ; Invalid a or h reverts. Invalid s2 returns false. Inclusive norm bound.
// DUP4 DUP10 AND @fail JUMPI
// 0x8fdf8abd9 DUP3 GT DUP4 DUP11 AND ISZERO AND
// 0x0 MSTORE 0x20 0x0 RETURN
// fail: JUMPDEST 0x0 0x0 REVERT
object "PackedFalconNorm" { code {
    verbatim_0i_0o(hex"610c0436105f3560e01c63254db0af18173417610235577f48014801480148014801480148014801480148014801480148014801480148017f18001800180018001800180018001800180018001800180018001800180018007f1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe1ffe7f4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff4fff7f80008000800080008000800080008000800080008000800080008000800080007f30003000300030003000300030003000300030003000300030003000300030007bffffffff00000000ffffffff00000000ffffffff00000000ffffffff77ffffffffffffffff0000000000000000ffffffffffffffff7dffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff5f5f5f60045b803580808c01178517945081610800013580808d0117861795508e0103808b018a16600f1c818d018b16600f1c016130010290038089038060201c891690891660201b178060401c881690881660401b178060801c9060801b17808716828816029160101c87169060101c8716020160e01c8201915080610400013580808c0117841793508c01808b018a16600f1c6130010290038089038060201c891690891660201b178060401c881690881660401b178060801c9060801b17808716828816029160101c87169060101c8716020160e01c82019150602001806104041861013757838916610235576408fdf8abd98211838a1615165f5260205ff35b5f5ffd")
} }
