#!/bin/bash

set -e

# Create virtual environment
python3 -m venv .venv
echo "✅ Virtual environment created in ./venv"

# Activate the virtual environment
source .venv/bin/activate
echo "✅ Activated virtual environment"

# Upgrade pip
pip install --upgrade pip

# Install requirements
pip install -r requirements.txt
echo "✅ Dependencies installed from requirements.txt"

