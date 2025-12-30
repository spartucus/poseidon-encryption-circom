import { buildPoseidon } from "circomlibjs";
import * as crypto from "crypto";

let poseidon: any;
let F: any;

export async function initPoseidon() {
    if (poseidon) return;
    poseidon = await buildPoseidon();
    F = poseidon.F;
}

export function getPoseidon() {
    if (!poseidon) throw new Error("Poseidon not initialized. Call initPoseidon() first.");
    return poseidon;
}

export function getF() {
    if (!F) throw new Error("Poseidon not initialized. Call initPoseidon() first.");
    return F;
}

export function genRandomNonce(): bigint {
    const buf = crypto.randomBytes(16); // 128 bits
    return BigInt("0x" + buf.toString("hex"));
}

export function poseidonEncrypt(
    plaintext: bigint[], 
    key: bigint[], 
    nonce: bigint
): bigint[] {
    const F = getF();
    const poseidon = getPoseidon();
    
    const L = plaintext.length;
    const RATE = 3;
    const n = Math.ceil((L + 2) / 3); // L=4 -> 2. L=1 -> 1.
    // However, circom: (L+2)\3.
    // L=1 -> (3)\3 = 1.
    // L=2 -> (4)\3 = 1.
    // L=3 -> (5)\3 = 1.
    // L=4 -> (6)\3 = 2.
    // Math.ceil((L+2)/3) matches?
    // L=1 -> 3/3 = 1.
    // L=2 -> 4/3 = 1.33 -> 2. WRONG.
    // Circom integer division truncates.
    // (L+2) \ 3.
    // L=2 -> 4 \ 3 = 1.
    // My calculation:
    // n = Math.floor((L + 2) / 3); ? No, wait.
    // Circom `\` is integer division.
    // (L+2) / 3.
    // Let's verify n in circuit logic.
    // If L=2. n=1.
    // i=0. RATE loops 0,1,2.
    // j=0: outIdx=0 < L. C[0] = P[0] + S[1].
    // j=1: outIdx=1 < L. C[1] = P[1] + S[2].
    // j=2: outIdx=2 >= L. 
    // Loop ends.
    // Prepare next state? i < n-1 (0 < 0) -> False.
    // Final Mix.
    // j=0: cIdx = 0*3 + 0 = 0. C[0].
    // j=1: cIdx = 1. C[1].
    // j=2: cIdx = 2 >= L. Pad 0.
    // Tag check C[2].
    // So for L=2, we need C[0], C[1], C[2] (Tag). Total 3.
    // Circuit expects `ciphertext[L+1]` i.e. size 3.
    // Seems correct.
    
    // So n = floor((L+2)/3).
    // Let's check L=4.
    // (4+2)/3 = 2.
    // i=0. C[0..2].
    // i=1. C[3].
    // Final Mix absorbs C[3] (index 3) and padding.
    // Tag C[4].
    // Correct.
    
    const nRounds = Math.floor((L + 2) / 3);
    const two128 = BigInt(2) ** BigInt(128);
    
    // Initial State
    // [0, key[0], key[1], nonce + length * 2^128]
    let state = [
        BigInt(0), 
        key[0], 
        key[1], 
        nonce + BigInt(L) * two128
    ];
    
    // Ensure state elements are in F?
    // nonce + L*2^128 might be large, but still within Fr (254 bits).
    // L is small. 2^128 is small compared to p.
    state = state.map(x => F.e(x));
    
    const ciphertext: bigint[] = new Array(L + 1);
    let outIdx = 0;
    
    for (let i = 0; i < nRounds; i++) {
        // Permutation
        // inputs to poseidon wrapper in circuit: inputs[0] is capacity.
        // In my logic: state is [Cap, Rate0, Rate1, Rate2].
        // poseidon(inputs, initState, nOut)
        // inputs = state.slice(1)
        // initState = state[0]
        const inputs = state.slice(1);
        const initState = state[0];
        
        // poseidon returns array if nOut > 1
        const outState = poseidon(inputs, initState, 4); 
        // outState is [Cap, Rate0, Rate1, Rate2] (Post permutation)
        
        // Squeeze & Encrypt
        for (let j = 0; j < RATE; j++) {
            if (outIdx < L) {
                // Ciphertext = Plaintext + Stream
                // Stream is outState[j+1]
                const stream = outState[j+1];
                const p = F.e(plaintext[outIdx]);
                ciphertext[outIdx] = F.toObject(F.add(p, stream));
                outIdx++;
            }
        }
        
        // Prepare Next State
        if (i < nRounds - 1) {
             const nextState = new Array(4);
             nextState[0] = outState[0]; // Capacity direct copy
             
             // Absorb Ciphertext
             for (let j = 0; j < RATE; j++) {
                 const cIdx = i * RATE + j;
                 if (cIdx < L) {
                     nextState[j+1] = F.e(ciphertext[cIdx]);
                 } else {
                     nextState[j+1] = F.zero;
                 }
             }
             state = nextState;
        } else {
            // Keep last state for Final Mix
            state = outState;
        }
    }
    
    // Final Tag Generation
    // strategies[n-1].out is currently in `state`.
    // We need to run one more permutation (finalMix)
    // But `finalMix` is a component `PoseidonStrategy(RATE)`.
    // It takes inputs.
    // finalMix.inputs[0] <== strategies[n-1].out[0]; // Capacity
    // finalMix.inputs[j+1] <== ciphertext[...] or 0
    
    const finalInputs = new Array(3);
    for (let j = 0; j < RATE; j++) {
        const cIdx = (nRounds - 1) * RATE + j;
        if (cIdx < L) {
            finalInputs[j] = F.e(ciphertext[cIdx]);
        } else {
            finalInputs[j] = F.zero;
        }
    }
    
    const finalCap = state[0];
    
    // Run Permutation for Final Mix
    const finalOut = poseidon(finalInputs, finalCap, 4);
    
    // Tag is finalOut[1]
    ciphertext[L] = F.toObject(finalOut[1]);
    
    return ciphertext;
}

export function poseidonDecrypt(
    ciphertext: bigint[],
    key: bigint[],
    nonce: bigint,
    length: number
): bigint[] {
    const F = getF();
    const poseidon = getPoseidon();
    
    const L = length;
    const RATE = 3;
    const nRounds = Math.floor((L + 2) / 3);
    const two128 = BigInt(2) ** BigInt(128);
    
    let state = [
        BigInt(0), 
        key[0], 
        key[1], 
        nonce + BigInt(L) * two128
    ];
    state = state.map(x => F.e(x));
    
    const plaintext: bigint[] = new Array(L);
    let outIdx = 0;
    
    for (let i = 0; i < nRounds; i++) {
        const inputs = state.slice(1);
        const initState = state[0];
        const outState = poseidon(inputs, initState, 4);
        
        for (let j = 0; j < RATE; j++) {
            if (outIdx < L) {
                // P = C - S
                const stream = outState[j+1];
                const c = F.e(ciphertext[outIdx]);
                plaintext[outIdx] = F.toObject(F.sub(c, stream));
                outIdx++;
            }
        }
        
        if (i < nRounds - 1) {
             const nextState = new Array(4);
             nextState[0] = outState[0];
             for (let j = 0; j < RATE; j++) {
                 const cIdx = i * RATE + j;
                 if (cIdx < L) {
                     nextState[j+1] = F.e(ciphertext[cIdx]);
                 } else {
                     nextState[j+1] = F.zero;
                 }
             }
             state = nextState;
        } else {
            state = outState;
        }
    }
    
    // Verify Tag
    const finalInputs = new Array(3);
    for (let j = 0; j < RATE; j++) {
        const cIdx = (nRounds - 1) * RATE + j;
        if (cIdx < L) {
            finalInputs[j] = F.e(ciphertext[cIdx]);
        } else {
            finalInputs[j] = F.zero;
        }
    }
    const finalCap = state[0];
    const finalOut = poseidon(finalInputs, finalCap, 4);
    
    const tag = F.toObject(finalOut[1]);
    if (tag !== ciphertext[L]) {
        throw new Error("Decryption failed: Tag mismatch");
    }
    
    return plaintext;
}

