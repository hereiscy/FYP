import os
import pefile
import hashlib
import array
import math
import csv
import argparse
import logging
from typing import Optional, List

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def get_md5(fname: str) -> str:
    """Calculate MD5 hash of a file"""
    hash_md5 = hashlib.md5()
    try:
        with open(fname, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    except IOError as e:
        logger.error(f"File read error: {e}")
        return "0" * 32  # Return null MD5

def get_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits"""
    if not data:
        return 0.0
    
    entropy = 0.0
    counts = array.array('L', [0] * 256)
    for byte in data:
        counts[byte] += 1
    
    for count in counts:
        if count == 0:
            continue
        p = count / len(data)
        entropy -= p * math.log2(p)
    
    return round(entropy, 6)  # Match dataset precision

def get_resources(pe: pefile.PE) -> List[List[float]]:
    """Extract resource entropy and sizes with improved error handling"""
    resources = []
    if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        return resources
    
    try:
        for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if not hasattr(resource_type, 'directory'):
                continue
                
            for resource_id in resource_type.directory.entries:
                if not hasattr(resource_id, 'directory'):
                    continue
                    
                for resource_lang in resource_id.directory.entries:
                    try:
                        data_rva = resource_lang.data.struct.OffsetToData
                        size = resource_lang.data.struct.Size
                        data = pe.get_data(data_rva, size)
                        entropy = get_entropy(data)
                        resources.append([entropy, size])
                    except pefile.PEFormatError as e:
                        logger.warning(f"Invalid resource entry: {e}")
                        continue
    except AttributeError as e:
        logger.warning(f"Resource parsing error: {e}")
    
    return resources

def get_version_info_size(pe: pefile.PE) -> int:
    """Count all version information entries accurately"""
    count = 0
    if not hasattr(pe, 'FileInfo'):
        return count
    
    try:
        for fileinfo in pe.FileInfo:
            if fileinfo.Key == 'StringFileInfo':
                for st in fileinfo.StringTable:
                    count += len(st.entries.items())
            elif fileinfo.Key == 'VarFileInfo':
                for var in fileinfo.Var:
                    count += len(var.entry.items())
        if hasattr(pe, 'VS_FIXEDFILEINFO'):
            count += 6  # Fixed fields in VS_FIXEDFILEINFO
    except AttributeError as e:
        logger.warning(f"Version info error: {e}")
    
    return count

def extract_infos(fpath: str) -> Optional[List]:
    """Main feature extraction function with enhanced validation"""
    try:
        pe = pefile.PE(fpath, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG']
            ]
        )
    except pefile.PEFormatError as e:
        logger.error(f"Invalid PE file: {fpath} - {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error loading {fpath}: {e}")
        return None

    features = [
        # Basic file info
        os.path.basename(fpath),        # Name
        get_md5(fpath),                 # md5
        
        # PE header features
        pe.FILE_HEADER.Machine,         # Machine
        pe.FILE_HEADER.SizeOfOptionalHeader,
        pe.FILE_HEADER.Characteristics,
        
        # Optional header features
        pe.OPTIONAL_HEADER.MajorLinkerVersion,
        pe.OPTIONAL_HEADER.MinorLinkerVersion,
        pe.OPTIONAL_HEADER.SizeOfCode,
        pe.OPTIONAL_HEADER.SizeOfInitializedData,
        pe.OPTIONAL_HEADER.SizeOfUninitializedData,
        pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        pe.OPTIONAL_HEADER.BaseOfCode,
        pe.OPTIONAL_HEADER.BaseOfData if hasattr(pe.OPTIONAL_HEADER, 'BaseOfData') else 0,
        pe.OPTIONAL_HEADER.ImageBase,
        pe.OPTIONAL_HEADER.SectionAlignment,
        pe.OPTIONAL_HEADER.FileAlignment,
        pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
        pe.OPTIONAL_HEADER.MinorOperatingSystemVersion,
        pe.OPTIONAL_HEADER.MajorImageVersion,
        pe.OPTIONAL_HEADER.MinorImageVersion,
        pe.OPTIONAL_HEADER.MajorSubsystemVersion,
        pe.OPTIONAL_HEADER.MinorSubsystemVersion,
        pe.OPTIONAL_HEADER.SizeOfImage,
        pe.OPTIONAL_HEADER.SizeOfHeaders,
        pe.OPTIONAL_HEADER.CheckSum,
        pe.OPTIONAL_HEADER.Subsystem,
        pe.OPTIONAL_HEADER.DllCharacteristics,
        pe.OPTIONAL_HEADER.SizeOfStackReserve,
        pe.OPTIONAL_HEADER.SizeOfStackCommit,
        pe.OPTIONAL_HEADER.SizeOfHeapReserve,
        pe.OPTIONAL_HEADER.SizeOfHeapCommit,
        pe.OPTIONAL_HEADER.LoaderFlags,
        pe.OPTIONAL_HEADER.NumberOfRvaAndSizes,
    ]

    # Section features
    sections = pe.sections
    section_count = len(sections)
    entropies = [s.get_entropy() for s in sections]
    raw_sizes = [s.SizeOfRawData for s in sections]
    virtual_sizes = [s.Misc_VirtualSize for s in sections]

    features += [
        section_count,                          # SectionsNb
        sum(entropies)/section_count if section_count else 0,
        min(entropies) if entropies else 0,
        max(entropies) if entropies else 0,
        sum(raw_sizes)/section_count if section_count else 0,
        min(raw_sizes) if raw_sizes else 0,
        max(raw_sizes) if raw_sizes else 0,
        sum(virtual_sizes)/section_count if section_count else 0,
        min(virtual_sizes) if virtual_sizes else 0,
        max(virtual_sizes) if virtual_sizes else 0,
    ]

    # Import/Export features
    try:
        imports = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)
        ordinal_imports = sum(1 for entry in pe.DIRECTORY_ENTRY_IMPORT 
                            for imp in entry.imports if not imp.name)
        features += [
            len(pe.DIRECTORY_ENTRY_IMPORT),  # ImportsNbDLL
            imports,                         # ImportsNb
            ordinal_imports,                 # ImportsNbOrdinal
        ]
    except AttributeError:
        features += [0, 0, 0]

    try:
        features.append(len(pe.DIRECTORY_ENTRY_EXPORT.symbols))  # ExportNb
    except AttributeError:
        features.append(0)

    # Resource features
    resources = get_resources(pe)
    if resources:
        res_entropies, res_sizes = zip(*resources)
        features += [
            len(resources),
            sum(res_entropies)/len(res_entropies),
            min(res_entropies),
            max(res_entropies),
            sum(res_sizes)/len(res_sizes),
            min(res_sizes),
            max(res_sizes),
        ]
    else:
        features += [0]*7

    # Final features
    try:
        features.append(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.Size)  # LoadConfigurationSize
    except AttributeError:
        features.append(0)

    features.append(get_version_info_size(pe))  # VersionInformationSize

    return features

def extract_features(fpath: str, label: int) -> Optional[List]:
    """Wrapper function with error handling"""
    try:
        features = extract_infos(fpath)
        if features is None:
            return None
        features.append(label)
        return features
    except Exception as e:
        logger.error(f"Critical error processing {fpath}: {e}")
        return None

def is_executable(filename):
    # Add more extensions if needed
    return filename.lower().endswith(('.exe', '.dll'))

def extract_features_from_dir(root_dir, output_csv, label, columns):
    """
    Recursively extract features from all executables in root_dir and subdirs.
    """
    results = []
    for dirpath, _, filenames in os.walk(root_dir):
        for fname in filenames:
            if is_executable(fname):
                fpath = os.path.join(dirpath, fname)
                features = extract_features(fpath, label)
                if features:
                    results.append(features)
                else:
                    print(f"[WARN] Could not extract features from: {fpath}")

    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter="|")
        writer.writerow(columns)
        writer.writerows(results)
    print(f"✅ Extracted features from {len(results)} files to {output_csv}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PE Feature Extractor")
    parser.add_argument("--single", help="Path to executable")
    parser.add_argument("--dir", help="Path to directory to scan recursively")
    parser.add_argument("--output", required=True, help="Output CSV path")
    parser.add_argument("--label", type=int, choices=[0,1], required=True, help="0 for malware, 1 for benign")
    args = parser.parse_args()

    columns = [
        "Name", "md5", "Machine", "SizeOfOptionalHeader", "Characteristics", "MajorLinkerVersion", "MinorLinkerVersion",
        "SizeOfCode", "SizeOfInitializedData", "SizeOfUninitializedData", "AddressOfEntryPoint", "BaseOfCode",
        "BaseOfData", "ImageBase", "SectionAlignment", "FileAlignment", "MajorOperatingSystemVersion",
        "MinorOperatingSystemVersion", "MajorImageVersion", "MinorImageVersion", "MajorSubsystemVersion",
        "MinorSubsystemVersion", "SizeOfImage", "SizeOfHeaders", "CheckSum", "Subsystem", "DllCharacteristics",
        "SizeOfStackReserve", "SizeOfStackCommit", "SizeOfHeapReserve", "SizeOfHeapCommit", "LoaderFlags",
        "NumberOfRvaAndSizes", "SectionsNb", "SectionsMeanEntropy", "SectionsMinEntropy", "SectionsMaxEntropy",
        "SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize", "SectionsMeanVirtualsize",
        "SectionsMinVirtualsize", "SectionMaxVirtualsize", "ImportsNbDLL", "ImportsNb", "ImportsNbOrdinal",
        "ExportNb", "ResourcesNb", "ResourcesMeanEntropy", "ResourcesMinEntropy", "ResourcesMaxEntropy",
        "ResourcesMeanSize", "ResourcesMinSize", "ResourcesMaxSize", "LoadConfigurationSize", "VersionInformationSize",
        "legitimate"
    ]

    if args.single:
        # Single file mode (existing logic)
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f, delimiter="|")
            writer.writerow(columns)
            result = extract_features(args.single, args.label)
            if result:
                writer.writerow(result)
                print(f"✅ Features extracted and saved to {args.output}")
            else:
                print("⚠️ No features extracted.")
    elif args.dir:
        # Directory mode (new logic)
        extract_features_from_dir(args.dir, args.output, args.label, columns)
    else:
        print("Please provide either --single or --dir argument.")