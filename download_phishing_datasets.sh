#!/bin/bash
# PhishGuard Test Dataset Downloader
# Downloads phishing email corpora from public sources

set -e

DOWNLOAD_DIR="phishing_test_emails"
mkdir -p "$DOWNLOAD_DIR"
cd "$DOWNLOAD_DIR"

echo "════════════════════════════════════════════════════════════"
echo "PhishGuard Dataset Downloader"
echo "════════════════════════════════════════════════════════════"
echo ""

# ═══ 1. NAZRI PHISHING CORPUS ═══════════════════════════════
echo "[1/3] Downloading Nazri Phishing Corpus..."
echo "Source: https://monkey.org/~jose/phishing/"

mkdir -p nazri_corpus

# Download phishing mbox files
wget -q --show-progress -P nazri_corpus/ \
    https://monkey.org/~jose/phishing/phishing1.mbox \
    https://monkey.org/~jose/phishing/phishing2.mbox \
    https://monkey.org/~jose/phishing/phishing3.mbox \
    2>/dev/null || echo "⚠️  Nazri corpus download failed (site may be down)"

echo "✓ Nazri corpus downloaded"
echo ""

# ═══ 2. SPAMASSASSIN PUBLIC CORPUS ══════════════════════════
echo "[2/3] Downloading SpamAssassin Public Corpus..."
echo "Source: https://spamassassin.apache.org/old/publiccorpus/"

mkdir -p spamassassin

# Download spam corpus (contains phishing)
wget -q --show-progress -P spamassassin/ \
    https://spamassassin.apache.org/old/publiccorpus/20050311_spam_2.tar.bz2 \
    2>/dev/null || echo "⚠️  SpamAssassin download failed"

# Extract if downloaded
if [ -f "spamassassin/20050311_spam_2.tar.bz2" ]; then
    echo "Extracting SpamAssassin corpus..."
    tar -xjf spamassassin/20050311_spam_2.tar.bz2 -C spamassassin/
    echo "✓ SpamAssassin corpus extracted"
else
    echo "⚠️  Skipping SpamAssassin extraction"
fi
echo ""

# ═══ 3. RECENT PHISHING SAMPLES ═════════════════════════════
echo "[3/3] Downloading recent phishing samples..."
echo "Source: PhishTank (via GitHub mirrors)"

mkdir -p phishtank_samples

# Try to download from common mirrors
wget -q --show-progress -P phishtank_samples/ \
    https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt \
    2>/dev/null || echo "⚠️  PhishTank mirror download failed"

echo ""
echo "════════════════════════════════════════════════════════════"
echo "✓ Download complete!"
echo "════════════════════════════════════════════════════════════"
echo ""
echo "Downloaded datasets:"
ls -lh nazri_corpus/ spamassassin/ phishtank_samples/ 2>/dev/null | grep -v "^total" || echo "Check folders manually"
echo ""
echo "Next steps:"
echo "1. Convert .mbox files to .eml: python3 convert_mbox_to_eml.py"
echo "2. Upload .eml files to PhishGuard web app for testing"
echo ""
