#!/bin/bash

source .venv/bin/activate
export PYTHONPATH=/Users/chromy/scratch/2026-07-19-fuzz/src:$PWD
mkdir -p fuzz/out

python -m killer_rabbit fuzz -m fuzz.vera_targets:parse -i fuzz/corpus -o fuzz/out -n 10 -- -V 60
