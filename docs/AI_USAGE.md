# AI Usage

This file describes how we used AI tools in each assignment of this project: what the AI helped with, what we decided and checked ourselves, and where the conversations are.

---

## Assignment 1 (Symmetric Encryption)

### Tools and conversations

1. **Claude (Anthropic)**
   View AI Conversation: https://claude.ai/share/d9177419-a7c7-4eba-929b-746e8e29564a
   ![Claude conversation](ai/screenshotclaude.jpeg)

2. **DeepSeek**
   View AI Conversation: https://chat.deepseek.com/share/4y3nily0ej8cm0xd9v
   ![DeepSeek conversation](ai/screenshotdeepseek.jpeg)

### What the AI helped with

#### Claude

1. Deployment: Claude compared hosting options (Supabase was not suitable for our SQLite and file-based design), prepared the deployment files and guided us step by step through PythonAnywhere.

#### DeepSeek

1. Whether combining AES-GCM, DES-CBC and RC4 in one pipeline is automatically more secure, and how the cipher order, key management and decryption order affect the weaknesses.
2. How to satisfy the assignment requirement to use DES and RC4 without claiming that the system is safe for real medical use.
3. Whether using a different key per layer limits the damage of one compromised key, and whether the cascade really gives a security benefit.
4. Whether a leaked database is safe when the keys are stored separately, and how key rotation can work without re-encrypting every large file (envelope encryption).

### How we checked the AI output

1. We did not accept the AI answers as they were. We tested the ciphers against official test vectors, and our tests try to open another user's file, change stored bytes and cut files short.
2. We compared the legal claims in the report with the text of UU PDP and the GDPR.
3. We checked the benchmark claims against our own measurements and corrected the report where the numbers differed.

---

## Assignment 2 (Key Sharing)

### Tools and conversations

1. **Claude (Anthropic)**
   View AI Conversation: https://claude.ai/share/ceab0f74-1dba-4ecc-af8b-272af4fb9da4
   ![Claude conversation 1](ai/screenshotclaude_a2_1.jpeg)

2. **Claude (Anthropic)**
   View AI Conversation: https://claude.ai/share/cbcfcb71-d8f9-4a6c-bd26-9f57a9d6ad8a
   ![Claude conversation 2](ai/screenshotclaude_a2_2.jpeg)

### What the AI helped with

#### Claude

We used Claude to discuss design choices and to review code we had already written. We wrote the feature, tests, benchmark and report ourselves.

Conversation 1 (design of the sharing scheme):

1. The scenario: the patient always approves, and the requester is a doctor, a caregiver or an administrative party.
2. Using one share key per approved request, so a leak or a revoke affects only that request.
3. Wrapping the file key (FEK) with the share key instead of re-encrypting a 90 MB video.
4. Using RSA-OAEP instead of PKCS#1 v1.5 (padding oracle), with one generic error message.
5. Token risks on WhatsApp, and binding the token to one request by putting the request ID inside the ciphertext.
6. Storing the share key wrapped with the patient's UMK, so it can be shown again and revoked.
7. Whether a fingerprint is enough to trust a public key from our own server (only if it is compared over another channel).

Conversation 2 (revocation, migration, code review):

1. How revoke and expiry should work: check expiry on every access and delete the wrapped keys, not only change a status. Revoking cannot take back data that was already opened.
2. How to migrate Assignment 1 accounts that have no RSA key pair: create the key at the next sign-in.
3. A review of the token functions in `asym.py` and of `approve` in `sharing.py` (authorization, input checks, approve/withdraw race, fingerprint check).

What we decided ourselves: we kept RSA-OAEP with one share key per request instead of the per-file grants with X25519 that Claude sketched. The token format, tables, code and report are ours.

### How we checked the AI output

1. We did not accept the AI answers as they were. We compared the suggestions with our own code and kept only what fit RekamKu.
2. We wrote tests for the sharing feature in `tests/test_sharing.py` (token round-trip, wrong private key, token bound to its share, tampered token, only the owner can approve, files of other users cannot be shared, revocation deletes keys, expiry, withdrawal, no plaintext in the new tables, a swapped public key is detected). The whole suite runs with `python -m unittest`.
3. We ran `bench/share_bench.py`, which measures the cost of sharing and runs 15 attack scenarios, including swapping the requester's public key in the database. We used these results, not the AI's claims, in the analysis.
4. We compared the legal claims about consent and health data in the report with the text of UU PDP.

---

## Assignment 3 (Digital Signatures on PDF Documents)

### Tools and conversations

1. **Claude (Anthropic)**
   View AI Conversation: https://claude.ai/share/3e5ddb3a-5e6f-4f90-b36e-b07f8e09ffbe
   ![Claude conversation 1](ai/Claude_A3.png)

2. **Claude (Anthropic)**
   View AI Conversation: https://claude.ai/share/a9953457-dd92-46bf-acbb-f69870f9b467
   ![Claude conversation 2](ai/Claude_A3_2.png)

### What the AI helped with

#### Claude

We used Claude to discuss design choices, to review code we had already written and to check claims in our report.

Conversation 1 (design questions and review of the DER encoder):

1. Who should sign and who should verify in a medical record scenario, and what a patient's signature on a lab result does and does not prove.
2. Which parts of a PDF signature count as "signature logic" under the assignment rule that libraries are only for key generation, hashing and encryption/decryption, and whether calling `private_key.sign()` is allowed. Claude advised asking the lecturer or teaching assistant for the exact boundary.
3. How a PDF signature is structured: `/ByteRange`, `/Contents`, `/SubFilter adbe.pkcs7.detached`, and why `/Contents` is left out of the hash.
4. Where to store the signing private key and the risks of signing on the server.
5. Whether a self-signed certificate is enough, what Adobe Acrobat shows for it, and how a recipient can be sure a key belongs to the patient.
6. A check of our DER code: encoding of positive integers whose top bit is 1, and whether the parser rejects non-minimal lengths. Claude ran the code and found that `as_int()` accepted non-minimal integers.
7. A review of the `sign` function, focused on the part that adds `AcroForm` and `Annots` to the page.

Conversation 2 (attack scenarios, benchmark, privacy and limitations):

1. Which attack scenarios to test on PDF signatures (incremental saving, signature wrapping, shadow attack) and which matter most for medical records.
2. How to read and rerun our own signing benchmark (`bench/sign_bench.py`, results in `bench/results/e10_sign_cost.csv` and `e11_sign_attacks.csv`), and where the signing time is actually spent.
3. What a trusted timestamp (RFC 3161) is, whether we need it, and what to write when `signingTime` is only a claim of the signer.
4. Whether putting the patient's username in the signer name and certificate is a privacy problem under UU PDP, and how to reduce it.
5. What the biggest weaknesses of our design are and which of them to state honestly in the report.
6. Checking two claims in our README (RSA-3072 as about 128-bit security per NIST SP 800-57, and which tools can read `adbe.pkcs7.detached`) and where to find sources.
7. How to show that our own CMS/DER implementation is correct without relying only on our own tests (comparing with a library and OpenSSL).

What we decided ourselves: Claude listed the risks (server-side signing, self-signed certificates, username in the certificate, signing time from the server clock), and we chose which ones to fix and which ones to document as limitations.

### How we checked the AI output

1. We did not accept the AI answers as they were. Where Claude estimated a range for signing time, we used our own measurements from `bench/sign_bench.py` instead, and Claude corrected its earlier statements after reading those numbers (the bottleneck is the cascade decryption and re-encryption, not RSA).
2. We tested the signature against attack scenarios in `bench/results/e11_sign_attacks.csv` and compared the results with poppler `pdfsig`.
3. For claims about standards and law (NIST SP 800-57, ISO 32000-1, Adobe documentation, UU PDP, electronic signature rules), we followed the sources Claude pointed to and wrote the limits in the report instead of claiming more than the sources support.
