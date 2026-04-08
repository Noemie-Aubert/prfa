import pandas as pd
import re

def clean_maritime_csv(input_file='maritime_cyber_incidents.csv', 
                       output_file='maritime_cyber_incidents_cleaned.csv'):
    """
    Full cleaning:
    - Unknown / Uknown / empty / NaN → NULL
    - Reference URLs: converts ALL newlines (\r\r, \n, \r) into clean pipes,
      removes garbage, keeps ONLY valid http/https URLs
    """
    df = pd.read_csv(input_file)
    
    # ==================== GENERAL CLEANING ====================
    unknown_variants = ['Unknown', 'Uknown', 'unknown', 'UNKNOWN']
    df = df.replace(unknown_variants, 'NULL')
    df = df.replace('', 'NULL')
    df = df.fillna('NULL')
    
    # ==================== REFERENCE URLS CLEANING (fixes url\r\rurl\r\rurl) ====================
    if 'Reference URLs' in df.columns:
        def clean_reference_urls(cell):
            if pd.isna(cell) or str(cell).strip() in ['NULL', '']:
                return 'NULL'
            
            text = str(cell).strip()
            
            # Convert EVERY newline (\r, \n, \r\r, \r\n) into " | "
            text = re.sub(r'[\r\n]+', ' | ', text)
            
            # Normalize multiple pipes/spaces
            text = re.sub(r'\s*\|\s*', ' | ', text)
            text = re.sub(r'\s+', ' ', text).strip()
            
            # Split and keep only valid URLs
            parts = [p.strip() for p in text.split(' | ') if p.strip()]
            
            valid_urls = []
            for part in parts:
                if part.startswith(('http://', 'https://')) and len(part) > 12:
                    # Take only the URL part (ignore any trailing text)
                    url = re.split(r'\s', part)[0]
                    valid_urls.append(url)
            
            return ' | '.join(valid_urls) if valid_urls else 'NULL'
        
        df['Reference URLs'] = df['Reference URLs'].apply(clean_reference_urls)
    
    # Strip whitespace from every string cell
    df = df.map(lambda x: str(x).strip() if isinstance(x, str) else x)
    
    # Save cleaned file
    df.to_csv(output_file, index=False)
    
    print("✅ Cleaning completed!")
    print(f"   • Input  : {input_file}")
    print(f"   • Output : {output_file}")
    print(f"   • Reference URLs now clean (no more \\r\\r or empty newlines)")
    
    return df

# Run it
if __name__ == "__main__":
    clean_maritime_csv()
