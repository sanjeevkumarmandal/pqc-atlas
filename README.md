# PQC-Atlas

A large-scale dataset of quantum-vulnerable and post-quantum cryptography usage in open-source code, certificates, and protocols.

## Status
Work in progress. Layer 1 (code scanner) is implemented.

## Layout
- `PQC_Atlas_01_code_scanner.ipynb`: Colab notebook that streams The Stack and records crypto API usage
- `detectors.py`: detection rules (algorithm, key size, curve, quantum status)

## Data
Data is not stored in this repository. Releases are archived on Zenodo (DOI added after first release).
Only hashes and derived features are published, not raw source code.

## License
MIT (code). Dataset license to be stated in the datasheet.
