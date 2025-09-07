# Hamming Seed Xor

This project contains a Python and a C version of a program *hamming-seed-xor* that can create and restore 2-of-3 BIP39 seed phrase backups. The Python version can create and read QR code files for the backup shares and the restored seed. This project however requires some external dependencies that may not be available at the time of an attempted restore. The C version does not support QR codes but should compile on any future Unix based system with just gcc and the standard C runtime available. Thus this version is the safe fallback in case setting up and running the Python project fails at a future restore attempt.

## How does it work?

The program splits a BIP39 mnemonic (12 or 24 words) into three shares (A,B,C) such that any two of the set reconstruct the original X. It can then combine any two shares of the set to recover X. Every share is a valid BIP39 seed phrase in its own right of the same length as the original mnemonic.

When entering seed phrases the program accepts full BIP39 words or unique prefixes like `aban` for `abandon`. You can either enter the words line by line or in one line separated by spaces.

You have to mark every share with its part number (A=1, B=2, C=3). When recovering X you must know two of the shares *and* their part number!

Every share of the backup is a valid BIP39 seed phrase itself. Every run of the backup step will create *different* shares.

***Attention: You should run this program with your real wallet seed phrase on an air-gapped system only!***

Test the recovery after creating the shares! The program itself will perform this test but you should also practice the interactive recovery from your backups before and after you put them into a metal backup solution.

You should store the three shares in different locations on metal backups. You may want to deposit some minor amount in the wallets represented by the backup shares. If one share is stolen or you're forced to give it away only the decoy wallet would be discovered, not you real wallet.

Only two of the shares in any combination are required for a recovery.
 
## How to setup and run the Python project?

```
./create-venv.sh
source .venv/bin/activate
./hamming-seed-xor.py --help
```

## How to setup and run the C project?

Make sure gcc is installed. From the following build commands you may want to exclude `-static` in order to create a smaller, dynamically linked executable.

```
cc -O3 -std=c11 -static -s hamming-seed-xor.c -o hamming-seed-xor
./hamming-seed-xor --help
```

***And alyways remember: Don't trust. Verify.***
