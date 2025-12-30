import * as path from "path";
const circom_tester = require("circom_tester");
const wasm = circom_tester.wasm;
import { initPoseidon, poseidonEncrypt, poseidonDecrypt, genRandomNonce } from "../ts/index";

describe("PoseidonEncryptCheck Circuit Test", () => {
    jest.setTimeout(300000);

    beforeAll(async () => {
        await initPoseidon();
    });

    it("should verify valid encryption for L=8", async () => {
        const circuitPath = path.join(__dirname, "../circom/test/test_8.circom");
        const circuit = await wasm(circuitPath, {
            include: [
                path.join(__dirname, "../node_modules")
            ]
        });

        const message = [
            BigInt(10), BigInt(20), BigInt(30), BigInt(40),
            BigInt(50), BigInt(60), BigInt(70), BigInt(80)
        ];
        const key = [BigInt(12345), BigInt(67890)];
        const nonce = genRandomNonce();

        const ciphertext = poseidonEncrypt(message, key, nonce);

        const input = {
            enabled: 1,
            key: key,
            nonce: nonce,
            plaintext: message,
            ciphertext: ciphertext
        };

        const witness = await circuit.calculateWitness(input, true);
        await circuit.checkConstraints(witness);
    });

    it("should fail verification if ciphertext is tampered", async () => {
        const circuitPath = path.join(__dirname, "../circom/test/test_8.circom");
        const circuit = await wasm(circuitPath, {
            include: [
                path.join(__dirname, "../node_modules")
            ]
        });

        const message = [
            BigInt(10), BigInt(20), BigInt(30), BigInt(40),
            BigInt(50), BigInt(60), BigInt(70), BigInt(80)
        ];
        const key = [BigInt(12345), BigInt(67890)];
        const nonce = genRandomNonce();

        const ciphertext = poseidonEncrypt(message, key, nonce);
        
        // Tamper ciphertext
        ciphertext[0] = BigInt(ciphertext[0]) + BigInt(1);

        const input = {
            enabled: 1,
            key: key,
            nonce: nonce,
            plaintext: message,
            ciphertext: ciphertext
        };

        let error;
        try {
            const witness = await circuit.calculateWitness(input, true);
            await circuit.checkConstraints(witness);
        } catch (e) {
            error = e;
        }
        
        expect(error).toBeDefined();
    });

    it("should encrypt and decrypt correctly in JS", () => {
        const message = [BigInt(1), BigInt(2), BigInt(3), BigInt(4)];
        const key = [BigInt(123), BigInt(456)];
        const nonce = genRandomNonce();
        
        const ciphertext = poseidonEncrypt(message, key, nonce);
        const decrypted = poseidonDecrypt(ciphertext, key, nonce, message.length);
        
        expect(decrypted.length).toBe(message.length);
        for(let i=0; i<message.length; i++) {
            expect(decrypted[i]).toBe(message[i]);
        }
    });
});

