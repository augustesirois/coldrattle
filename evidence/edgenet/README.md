# Coldrattle on Solana Edgenet

Edgenet is a Solana test network that runs sBPF v3 programs and SIMD-0759 v2 transactions. Its SOL comes from airdrops, so nothing here is real money. **Edgenet is expected to be wiped around 2026-12-24**, and every address below will then be gone.

Everything was done by one manual run of `.github/workflows/deploy-edgenet.yml`, on commit `25ffff3`:
https://github.com/augustesirois/coldrattle/actions/runs/50467293323

The run built `coldrattle.so` from the proved source, deployed it, verified the onchain bytes, and ran a live vault: create, init, deposit, a WOTS-signed spend, a refused replay, and a second spend. A throwaway ML-DSA-44 key (a SIMD-0759 typed signer, made in the runner by [typedsigner](https://github.com/augustesirois/curbline/tree/85f9c037dffae121890f980f45641b69f59f33c5/packages/typedsigner)) paid for and signed every transaction, the deploy included. That key was deleted at the end of the run.

All values below come from the run's log and job summary. The program, vault and recipient accounts and the spend transactions were also read back afterwards with `getAccountInfo`, `getBalance` and `getTransaction`.

## The program

| | |
|---|---|
| program id | `HmG7PP338D3NUQJ2oZkiGgtdH6onGAZgxoEFadWBT8up` (createWithSeed(deployer, "coldrattle", loader v3)) |
| ProgramData | `5t8W88QocShrK2yTNwf35EHpMp6qzoB25g2XY8j8zgJL` (162,285 bytes: 45-byte header + maxDataLen 162,240) |
| upgrade authority | `4pXyBdKZx3Cc5Cc8FQULQkxVRiKSWQyPmmoNJFX1sK7S`, handed over in `5f6c83a60ba625f0b50d6fbdab14aa0b23e1c5ccea63f10fc0773ab16e4de071` |
| deployer and payer | `ATmXW6u58TJZiU1BWTpnW3BdnjQU7adrh554xk6VkSt1` (ML-DSA-44, throwaway) |
| last deploy slot | 696,841 |
| local `.so` sha256 | `d7336a3f4ef8836594ceeb8c65cec2e9fa9f86a70971b2a7001049f616b9c6e4` (81,120 bytes), the same as in the top-level README |
| onchain sha256 | `d7336a3f4ef8836594ceeb8c65cec2e9fa9f86a70971b2a7001049f616b9c6e4`: ProgramData after its 45-byte header, first 81,120 bytes; the other 81,120 bytes are zero |

The deploy took 22 v2 transactions. A txid is hex(BLAKE3("solana-tx-message-v1" ‖ message)), the id Edgenet returns for v2 transactions:

| step | txid |
|---|---|
| buffer 1/1 | `eded2ecae46ff22e15d9e903fadd5a906df392bc2dab77cdabfddb68370db3da` |
| write 1/20 | `0c1badd95860e26be13d6f729740aeeea4150f71aed85e509aff2ff5edd5609b` |
| write 2/20 | `34b4a7cc0823670f5d71807e0989c5b001f703a58cb1409959c3efbacd70577c` |
| write 3/20 | `0ee8c3931cbd27a6f50e83a23323565eaf2c445dd7bfadc4ec391aaf3d7e5698` |
| write 4/20 | `c142d1cd11d48977dfe039c37cd2845cc0f9992630d507aee914f7043cf513c1` |
| write 5/20 | `160e075fa498f1a336b3cebb03e7b1b69c1b94b5fd6392472aa73bdf02d55bdc` |
| write 6/20 | `cc2b3d52c3a4cf081f3b896c19c8d7c36a1238faf20579b19bf9705284a92a99` |
| write 7/20 | `2843521e49cffa6267351f61a9b388d976e59216909dc2bf7222a241285775e4` |
| write 8/20 | `03ac3c939750f32eeb5f3582b6e714ece408ee2a8d89029308e8fa72f1109011` |
| write 9/20 | `74605d32b0c63d837aefb860c59bb02a5e535df39d871c841c8b2220940ea9c7` |
| write 10/20 | `f7e4768fa529047a1567d79236192f94b93b89a6163e44131c5282b4786bdf14` |
| write 11/20 | `5344721d439e575a50623b3cf62dd4c390dd0b0b38b0ad1e94ad251730588293` |
| write 12/20 | `e84e3183f4d75e56818c3a15a7c9452d3f5d4cf842a2e7679e4858bf5611c246` |
| write 13/20 | `f145cbc39121b296a26a1a57eec0a1718de19407e780b0f62895d333806810c1` |
| write 14/20 | `207a232062269cca423aef97d9bcb5e3d4f514f0db3ec241e69dfb1788b5ee89` |
| write 15/20 | `628bd27aae4f281259dadddf93836f8983d6753bf0fcad2024136fe83d04e2ee` |
| write 16/20 | `3420fec7ce648e0eccf2f5fc8942a5d6d5c781a761b0c18e1fcd00317c49a5c5` |
| write 17/20 | `00063453c84328f29b9406e2b729ce52787e533aadee126a3028852ebf766ec8` |
| write 18/20 | `a8814adfcc74531ebcb31f628a9ed50d13caa121384f1f2eea94706ff6700616` |
| write 19/20 | `82eaf061ae20a53a6f88f45256e5f6475be19d4f188ce1c095dcc4bb07ec8aec` |
| write 20/20 | `35f96ad24aa997cb2f0d1ed8d176bc151490e882da331f8836c24493891d6688` |
| deploy 1/1 | `b819405897412d14dc57be27243e6661c0128b8cf442511d85c0c22ecefa9bca` |

## The live vault

The script is `tools/edgenet/demo.mjs`. Each WOTS key and signature came from `tools/wots.py`, with a fresh random seed that was never printed. The vault address is a fresh Ed25519 key that signed only the create and init transactions. Every transaction is a v2 transaction paid by the ML-DSA key. A spend asks for 1,400,000 CU in the v2 config, and every transaction sets the loaded-accounts limit to 524,288 bytes.

| | |
|---|---|
| vault | `4KCHGqmfPAnMTUqY7ZGs5csAAsbKciySg9RAAQgSKgA7` |
| recipient 0 | `6E3xsr5Qf3HfWG37UBbgybV6owvww7fBE96g92HNLhuW` (fresh) |
| recipient 1 | `3yjmue5wc88uMxcXdXWXQ1f4t3AJhyVmrm6EicKbGtwr` (fresh) |
| C0 | `47e5ec8e0e06a21fd492e60e13c752e0b4fcd8c154f4fdc9921ad95ff1cf6ce4` |
| C1 | `413ccdf48e3c9bc95d7cbf36fe52d3dfd3b8ef761c6cb93de19935e465c64022` |
| C2 | `5555d0c9175586e46d7e5c5eb3f653599104ddc51a60d6bcbfc346259289087f` |

| # | step | txid | slot | bytes | CU used | fee (lamports) | result |
|---|---|---|---:|---:|---:|---:|---|
| 1 | create the vault account (System CreateAccount, 48 B, owner = Coldrattle, 1,224,960 lamports) | `f57c18f426545fdaf901d9e5d27b8d093cb71e21ffb0e85acd790a3b44e6219d` | 696,888 | 4,003 | 150 | 10,000 | ok |
| 2 | init (op 0): counter 0, commitment C0 | `fdee578b076b855b5b6fd264b2e27da90e38c6a22a5316df43fd0f8b07a4de96` | 696,895 | 3,983 | 247 | 10,000 | ok |
| 3 | deposit 5 SOL (System transfer from the ML-DSA payer) | `5517592e260e40783b79591a606b339f10b72e74ed674f9dd2bea75a3f631e03` | 696,900 | 3,898 | 150 | 5,000 | ok |
| 4 | spend 1 SOL to recipient 0 at counter 0, WOTS signature, next commitment C1 | `36e438f7d7a8584f86de24d8bce987a71f6a5baa30b676b1efc2a5bca162d5e5` | 696,905 | 4,775 | 764,798 | 5,000 | ok |
| 5 | replay of spend 4, simulateTransaction (not sent) | none | | | 342 | | Custom 13 (key reuse: its next commitment is now the stored one) |
| 6 | replay of spend 4, sent | `517b2d99731dfe827068b7272c209dd7a25690b5da6c792c429e1551251e2178` | 696,912 | 4,775 | 342 | 5,000 | Custom 13, landed as failed; nothing moved |
| 7 | the counter-0 signature with next commitment C2, simulateTransaction (not sent) | none | | | 832,989 | | Custom 14 (bad signature, after the full verify) |
| 8 | spend 1.5 SOL to recipient 1 at counter 1, WOTS signature, next commitment C2 | `137f23b2123453324d3e3df2fde740ff32e086e30be36ddb1be75637b4d48b12` | 696,919 | 4,775 | 730,628 | 5,000 | ok |

After each step the script read back the vault's lamports, owner and 48 data bytes and the recipients' balances, and each one matched the expected value exactly:

| account | before | after |
|---|---:|---:|
| payer (ML-DSA) | 8,868,349,080 | 3,867,084,120 (rent 1,224,960 + deposit 5,000,000,000 + fees 40,000) |
| vault | none | 2,501,224,960; data `coldvlt1` ‖ counter 2 ‖ C2 |
| recipient 0 | 0 | 1,000,000,000 |
| recipient 1 | 0 | 1,500,000,000 |

### Compute units

The spends hashed 4,590 (counter 0) and 4,335 (counter 1) chain steps. The README model `134 × hashes + 149,888` gives 764,948 and 730,778. Edgenet charged exactly 150 CU less in both cases. 150 CU is what a `SetComputeUnitLimit` instruction costs. The LiteSVM harness adds one to every transaction, and the model was fitted there. A v2 transaction does not need one: it sets the limit in its message config. Both spends are far below the 1,277,498 CU worst case.
