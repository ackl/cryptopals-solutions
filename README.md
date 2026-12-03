my WIP solutions for [the cryptopals crypto challenges](https://cryptopals.com/)

## setup

Needs [uv](https://docs.astral.sh/uv/getting-started/installation/). It fetches Python 3.13 and pycryptodome for you:

```sh
uv sync
```

## running

From the repo root (data files are read from `./data`):

```sh
uv run cryptopals-solutions                 # every challenge, in order
uv run python -m cryptopals.challenge17     # a single challenge
```
