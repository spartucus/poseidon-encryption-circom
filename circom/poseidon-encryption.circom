pragma circom 2.0.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

// Wrapper to standard Circomlib PoseidonEx to act as a Permutation function on full state
template PoseidonStrategy(nRate) {
    var t = nRate + 1;
    signal input inputs[t]; // Full state input: [Capacity, Rate_0, Rate_1, ...]
    signal output out[t];   // Full state output after permutation

    // PoseidonEx(nInputs, nOuts)
    // It maps initialState -> State[0], and inputs[i] -> State[i+1]
    component pEx = PoseidonEx(nRate, t); 
    
    pEx.initialState <== inputs[0];
    for(var i=0; i<nRate; i++) {
        pEx.inputs[i] <== inputs[i+1];
    }
    
    for(var i=0; i<t; i++) {
        out[i] <== pEx.out[i];
    }
}

// Verifies that 'ciphertext' is the valid encryption of 'plaintext' under 'key' and 'nonce'
// Implements Poseidon Sponge Encryption
template PoseidonEncryptCheck(L) {
    // L: Length of plaintext array
    // Output Ciphertext length is L + 1 (includes MAC tag)
    
    signal input enabled; // If 0, checks are skipped
    signal input key[2];
    signal input nonce;
    signal input plaintext[L];
    signal input ciphertext[L + 1]; 

    var two128 = 2 ** 128;
    
    // We use t=4 (nInputs=3). Capacity=1, Rate=3.
    var RATE = 3;
    var n = (L + 2) \ 3; // Rounds needed
    
    component strategies[n + 1];
    
    // -------------------------------------------------
    // Initial State Permutation
    // State_0 = [0, Key0, Key1, Nonce + Length]
    // -------------------------------------------------
    strategies[0] = PoseidonStrategy(RATE); 
    strategies[0].inputs[0] <== 0;
    strategies[0].inputs[1] <== key[0];
    strategies[0].inputs[2] <== key[1];
    strategies[0].inputs[3] <== nonce + (L * two128); 
    
    var outIdx = 0;
    
    for (var i = 0; i < n; i++) {
        // 1. Squeeze & Encrypt
        // strategies[i].out is the state AFTER permutation
        
        for (var j = 0; j < RATE; j++) {
            if (outIdx < L) {
                // Ciphertext = Plaintext + Stream
                // enabled * (C - (P + S)) === 0
                enabled * (ciphertext[outIdx] - (plaintext[outIdx] + strategies[i].out[j + 1])) === 0;
                outIdx++;
            }
        }

        // 2. Prepare Next State
        if (i < n - 1) { 
            strategies[i + 1] = PoseidonStrategy(RATE);
            
            // Chain Capacity (Direct copy)
            strategies[i + 1].inputs[0] <== strategies[i].out[0]; 
            
            // Absorb Ciphertext (Feedback)
            // The next state input is the ciphertext we just verified/generated
            for (var j = 0; j < RATE; j++) {
                var cIdx = i * RATE + j;
                if (cIdx < L) {
                     strategies[i + 1].inputs[j + 1] <== ciphertext[cIdx];
                } else {
                     // Padding
                     strategies[i + 1].inputs[j + 1] <== 0; 
                }
            }
        } 
    }

    // 3. Final Tag Generation
    component finalMix = PoseidonStrategy(RATE);
    finalMix.inputs[0] <== strategies[n-1].out[0]; // Capacity
    
    for (var j = 0; j < RATE; j++) {
        var cIdx = (n - 1) * RATE + j;
        if (cIdx < L) {
            finalMix.inputs[j + 1] <== ciphertext[cIdx];
        } else {
            finalMix.inputs[j + 1] <== 0;
        }
    }
    
    // Tag check
    enabled * (ciphertext[L] - finalMix.out[1]) === 0;
}
