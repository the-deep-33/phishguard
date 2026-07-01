#!/usr/bin/env python3
"""
Download phishing datasets from Kaggle
Requires: pip install kaggle
Setup: Place kaggle.json in ~/.kaggle/ (get from kaggle.com/account)
"""

import os
import sys
from pathlib import Path

try:
    from kaggle.api.kaggle_api_extended import KaggleApi
except ImportError:
    print("❌ Kaggle API not installed")
    print("Install with: pip install kaggle")
    sys.exit(1)


def download_kaggle_datasets():
    """Download phishing email datasets from Kaggle"""
    
    # Check for Kaggle credentials
    kaggle_json = Path.home() / '.kaggle' / 'kaggle.json'
    if not kaggle_json.exists():
        print("❌ Kaggle credentials not found")
        print("")
        print("Setup instructions:")
        print("1. Go to https://www.kaggle.com/account")
        print("2. Scroll to 'API' section")
        print("3. Click 'Create New API Token'")
        print("4. Save kaggle.json to ~/.kaggle/ (Linux/Mac) or C:\\Users\\YourName\\.kaggle\\ (Windows)")
        print("5. Run this script again")
        sys.exit(1)
    
    # Initialize API
    api = KaggleApi()
    api.authenticate()
    
    output_dir = Path('kaggle_phishing_datasets')
    output_dir.mkdir(exist_ok=True)
    
    print("════════════════════════════════════════════════════════════")
    print("Kaggle Phishing Dataset Downloader")
    print("════════════════════════════════════════════════════════════")
    print("")
    
    datasets = [
        {
            'name': 'naserabdullahalam/phishing-email-dataset',
            'description': 'Phishing Email Dataset (18k emails)',
        },
        {
            'name': 'subhajournal/phishingemails',
            'description': 'Phishing Emails Dataset (CSV)',
        },
    ]
    
    for idx, dataset in enumerate(datasets, 1):
        print(f"[{idx}/{len(datasets)}] Downloading: {dataset['description']}")
        print(f"  Dataset: {dataset['name']}")
        
        try:
            api.dataset_download_files(
                dataset['name'],
                path=output_dir,
                unzip=True
            )
            print(f"  ✓ Downloaded to {output_dir}/")
        except Exception as e:
            print(f"  ⚠️  Download failed: {e}")
        
        print("")
    
    print("════════════════════════════════════════════════════════════")
    print("✓ Kaggle downloads complete!")
    print("════════════════════════════════════════════════════════════")
    print("")
    print(f"Files saved to: {output_dir.absolute()}")
    print("")
    
    # List downloaded files
    files = list(output_dir.rglob('*'))
    print(f"Downloaded {len(files)} files:")
    for f in files[:10]:
        if f.is_file():
            print(f"  - {f.name} ({f.stat().st_size // 1024} KB)")
    
    if len(files) > 10:
        print(f"  ... and {len(files) - 10} more files")
    
    print("")
    print("Note: Kaggle datasets are usually CSV format.")
    print("To convert CSV to .eml, you'll need custom parsing.")


if __name__ == '__main__':
    download_kaggle_datasets()
