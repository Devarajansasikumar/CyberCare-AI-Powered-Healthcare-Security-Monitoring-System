"""
Download Medical Datasets from Kaggle
Uses kaggle API to download all required datasets
"""

import os
import sys

# Add kaggle to path if needed
try:
    import kaggle
    print("✅ Kaggle module found!")
except ImportError:
    print("❌ Kaggle not installed. Run: pip install kaggle")
    sys.exit(1)

# Check for Kaggle credentials
kaggle_json_path = os.path.expanduser("~/.kaggle/kaggle.json")
if not os.path.exists(kaggle_json_path):
    print("\n❌ Kaggle API credentials not found!")
    print("\n📝 Setup Instructions:")
    print("1. Go to: https://www.kaggle.com/")
    print("2. Login → Click profile → Settings")
    print("3. Scroll to 'API' section")
    print("4. Click 'Create New Token'")
    print("5. Download kaggle.json")
    print(f"6. Copy kaggle.json to: {kaggle_json_path}")
    print("\nOR create folder and copy manually:")
    print(f"   mkdir {os.path.dirname(kaggle_json_path)}")
    print(f"   copy kaggle.json {kaggle_json_path}")
    sys.exit(1)

print("✅ Kaggle credentials found!")

# Create datasets folder
os.makedirs("datasets", exist_ok=True)
os.chdir("datasets")

datasets_to_download = [
    {
        'name': 'Heart Disease (Cardiology)',
        'dataset': 'johnsmith88/heart-disease-dataset',
        'file': 'heart.csv'
    },
    {
        'name': 'Parkinsons Disease (Neurology)',
        'dataset': 'vikasukani/parkinsons-disease-data-set',
        'file': 'parkinsons.data'
    },
    {
        'name': 'Spine Disease (Orthopedics)',
        'dataset': 'uciml/biomechanical-features-of-orthopedic-patients',
        'file': 'column_2C_weka.csv'
    },
    {
        'name': 'Thyroid Disease (Pediatrics)',
        'dataset': 'emmanuelfwerr/thyroid-disease-data',
        'file': 'thyroidDF.csv'
    },
    {
        'name': 'Dermatology (Skin Disease)',
        'dataset': 'olyadgetch/dermatology-dataset-classification',
        'file': 'dermatology.csv'
    }
]

print("\n" + "="*70)
print("📥 DOWNLOADING MEDICAL DATASETS FROM KAGGLE")
print("="*70 + "\n")

for idx, dataset_info in enumerate(datasets_to_download, 1):
    print(f"\n[{idx}/5] Downloading {dataset_info['name']}...")
    print(f"    Dataset: {dataset_info['dataset']}")
    
    try:
        # Download dataset
        kaggle.api.dataset_download_files(
            dataset_info['dataset'],
            path='.',
            unzip=True,
            quiet=False
        )
        
        # Check if file exists
        if os.path.exists(dataset_info['file']):
            file_size = os.path.getsize(dataset_info['file']) / 1024  # KB
            print(f"    ✅ Downloaded: {dataset_info['file']} ({file_size:.2f} KB)")
        else:
            print(f"    ⚠️ File not found: {dataset_info['file']}")
            print(f"    Check downloaded files in datasets/ folder")
            
    except Exception as e:
        print(f"    ❌ Error: {e}")
        print(f"    Try manual download: https://www.kaggle.com/datasets/{dataset_info['dataset']}")

print("\n" + "="*70)
print("✅ DOWNLOAD COMPLETE!")
print("="*70)

# List all downloaded files
print("\n📁 Downloaded files:")
for file in os.listdir('.'):
    if file.endswith(('.csv', '.data', '.txt')):
        size = os.path.getsize(file) / 1024
        print(f"   - {file} ({size:.2f} KB)")

print("\n🎯 Next step: Run train_all_disease_models.py to train ML models")
