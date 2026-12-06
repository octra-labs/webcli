# octra wallet (webcli)
![Version](https://img.shields.io/badge/version-0.06.03--alpha-blue)


a full-fledged web client based on a local server for working with the octra network (compatible with both **DEVNET** and **MAINNET ALPHA**).

you can send txs, encrypt and decrypt balances, conduct stealth txs, and much more

use the network menu in the header to switch between mainnet and devnet. online status is shown separately.

separate wallet processes or machines using the same key do not coordinate claims. only the node checks whether an output has already been spent.

## requirements

- c++17 compiler (GCC/Clang)
- openSSL 3.x
- libpvac (from `pvac/` directory)


### macOS (homebrew)

```
brew install openssl@3
```

### linux (debian or ubuntu)

```
sudo apt install g++ libssl-dev make
```

then (valid for both)

```
chmod +x setup.sh
./setup.sh
./octra_wallet
```

### windows

double click `setup.bat` or run it from command prompt
it will install everything automatically and then:

```
octra_wallet.exe
```

open `http://127.0.0.1:8420` in your browser


### windows (MSYS2)

install [MSYS2](https://www.msys2.org/), open MinGW64 shell:

```
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl make
```

## build

```
make
```

## run

```
./octra_wallet # default port 8420
./octra_wallet 9000 # custom port
```

on windows:

```
octra_wallet.exe
octra_wallet.exe 9000
```

open `http://127.0.0.1:8420` in your browser

## launch

0. open `http://127.0.0.1:8420` directly in your browser (the wallet opens it automatically). for first-time setup or locked password recovery, enter the `Setup code` printed in your terminal
1. choose a wallet password (PIN) containing 8-64 characters
2. your encrypted wallet file is stored in `data/wallet.oct`
3. browser auth uses an `HttpOnly; SameSite=Strict` session cookie rotated on switch, password change, or network change and cleared on lock
4. transaction signing, key export, API key reveal, and settings always require your password; you can optionally enable a 5 or 15 minute unlocked session for local FHE decrypt, account rename, and saved tx retry/discard

password shorter than 15 characters must include a letter, a digit, and a special character; password managers are supported for generating and autofilling it

we adhere to a policy of completely eliminating third-party software where possible, we have zero tolerance for vendor dependencies, we only included well-known libs and point implementations in the build, the rest was completely written from scratch by hand to avoid the use of third-party code for security reasons

## vendor libraries

- [cpp-httplib](https://github.com/yhirose/cpp-httplib) (MIT)
- [nlohmann/json](https://github.com/nlohmann/json) (MIT)
- [TweetNaCl](https://tweetnacl.cr.yp.to/) (public domain)
