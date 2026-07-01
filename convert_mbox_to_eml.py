#!/usr/bin/env python3
"""
Convert .mbox files to individual .eml files
Usage: python3 convert_mbox_to_eml.py <input.mbox> <output_dir>
"""

import sys
import os
import mailbox
from pathlib import Path


def convert_mbox_to_eml(mbox_path: str, output_dir: str, max_emails: int = 50):
    """
    Extract emails from .mbox file and save as individual .eml files.
    
    Args:
        mbox_path: Path to .mbox file
        output_dir: Directory to save .eml files
        max_emails: Maximum number of emails to extract (default 50)
    """
    mbox_path = Path(mbox_path)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"📦 Reading: {mbox_path.name}")
    print(f"📁 Output: {output_dir}")
    print("")
    
    try:
        mbox = mailbox.mbox(str(mbox_path))
        
        extracted = 0
        for idx, message in enumerate(mbox):
            if extracted >= max_emails:
                print(f"✓ Reached limit of {max_emails} emails")
                break
            
            # Get subject for filename (sanitize)
            subject = message.get('Subject', f'email_{idx}')
            subject = subject[:50].replace('/', '_').replace('\\', '_')
            
            # Generate filename
            filename = f"{idx:04d}_{subject}.eml"
            filepath = output_dir / filename
            
            # Save as .eml
            with open(filepath, 'wb') as f:
                f.write(bytes(message))
            
            extracted += 1
            if extracted % 10 == 0:
                print(f"  Extracted: {extracted} emails...")
        
        print(f"✓ Extracted {extracted} emails from {mbox_path.name}")
        print("")
        
    except Exception as e:
        print(f"❌ Error processing {mbox_path}: {e}")
        print("")


def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  Single file:  python3 convert_mbox_to_eml.py phishing1.mbox output_dir/")
        print("  Batch mode:   python3 convert_mbox_to_eml.py")
        print("")
        print("Batch mode will process all .mbox files in current directory")
        sys.exit(1)
    
    # Batch mode: process all .mbox files in directory
    if len(sys.argv) == 1 or sys.argv[1] == "batch":
        print("═══════════════════════════════════════════════════")
        print("Batch Mode: Processing all .mbox files")
        print("═══════════════════════════════════════════════════")
        print("")
        
        mbox_files = list(Path('.').glob('**/*.mbox'))
        if not mbox_files:
            print("❌ No .mbox files found in current directory")
            sys.exit(1)
        
        for mbox_file in mbox_files:
            output_dir = Path('eml_output') / mbox_file.stem
            convert_mbox_to_eml(str(mbox_file), str(output_dir), max_emails=30)
        
        print("✓ Batch conversion complete!")
        print(f"  Total .eml files: {sum(1 for _ in Path('eml_output').rglob('*.eml'))}")
        
    # Single file mode
    else:
        mbox_path = sys.argv[1]
        output_dir = sys.argv[2] if len(sys.argv) > 2 else 'eml_output'
        
        if not os.path.exists(mbox_path):
            print(f"❌ File not found: {mbox_path}")
            sys.exit(1)
        
        convert_mbox_to_eml(mbox_path, output_dir)
        print("✓ Conversion complete!")


if __name__ == '__main__':
    main()
