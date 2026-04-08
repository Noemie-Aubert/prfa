from admiral.misc import *
from admiral.mapping import *

import json
import requests
import csv

# if __name__ == '__main__':
def aggregate_admiral_mcad(output_csv, admiral_csv, mcad_csv):
    """
    Reads, standardizes, and merges ADMIRAL and MCAD dataset CSV files.
    Normalizes dates, locations, and incident categorizations, then outputs a unified CSV.
    """
    # csv_file = 'result.csv'
    # admiral = read_csv_file('admiral_data_filtered.csv')
    # mcad = read_csv_file('mcad.csv')
    csv_file = output_csv
    admiral = read_csv_file(admiral_csv)
    mcad = read_csv_file(mcad_csv)

    result = []

    # process admiral
    for row in admiral:
        year = row["created"][0:4]
        month = row["created"][4:6]
        day = row["created"][6:8]
        if day == "XX":
            day = "NULL"
        if month == "XX":
            month = "NULL"

        obj = {
                "year": year,
                "month": month,
                "day": day,
                "incident_type": row["incident_type"].lower(),
                "victim_country": [row["location"]],
                "incident_location": "UNAVAILABLE",
                "attacker_category": mapping_incident_type(row["incident_type"]),
                "sector_category": mapping_sector_type(row["sector"]),
                "attacker_country": "UNAVAILABLE",
                "attacker_group": row["threat_actor"],
                "sector": row["sector"],
                "description": row["description"]
        }

        result.append(obj)

    # process mcad data
    for row in mcad:
        year = row["Year"]
        month = month_to_number(row["Month"])
        day = row["Reference number"][6:8]
        if month == "NULL":
            day = "NULL"
        else:
            try:
                val = int(day)
            except:
                day = "NULL"
            if val >= 32:
                day = "NULL"

        victim_countries = []
        countries = (row["Incident country"])
        if countries != "NULL":
            for country in countries.split(", "):
                country = country.strip()
                code = get_country_code(country)
                victim_countries.append(code)
            # victim_countries = f'"{", ".join(countries)}"'
        else:
            victim_countries = "NULL"

        attacker_country = row["Attacker country"]
        attacker_countries = []
        if attacker_country != "NULL":
            for country in attacker_country.split(", "):
                attacker_countries.append(get_country_code(country))
            # attacker_countries = f'"{", ".join(attacker_countries)}"'
        else:
            attacker_countries = "NULL"

        obj = {
                "year": year,
                "month": month,
                "day": day,
                "description": row["Summary"],
                "incident_location": row["Incident location"], # MCAD ONLY
                "victim_country": victim_countries,
                "attacker_country": attacker_countries, # MCAD ONLY
                "attacker_group": "UNAVAILABLE", # ADMIRAL
                "attacker_category": mapping_incident_type(row["Method"]),
                "incident_type": row["Method"].lower(),
                "sector": row["Victim Type"],
                "sector_category": mapping_sector_type(row["Victim Type"])
        }

        result.append(obj)

    # remove double
    final_with_double = []
    for row in result:
        if row["victim_country"] != "NULL":
            new_row = row
            for country in row["victim_country"]:
                new_row["victim_country"] = country
                final_with_double.append(new_row)
        else:
            final_with_double.append(row)

    write_incidents_to_csv(final_with_double, csv_file)

def extract_admiral_data(output_filename):
    """
    Downloads incident data in JSON format from the ADMIRAL API endpoint, extracts
    relevant fields (including nested objects like location and references), and
    saves the processed data into a CSV file.
    """
    response = requests.get("https://www.m-cert.fr/admiral/admiral_bundle.json")
    response.raise_for_status()
    data = response.json()

    objects = data.get('objects', data) if isinstance(data, dict) else data
    if not isinstance(objects, list):
        objects = [objects]

    # columns = [
    #     'first_seen', 'last_seen', 'objective', 'impact', 'organization',
    #     'attack_vector', 'attribution_confidence', 'affected_assets',
    #     'mitigation', 'response', 'related_incidents', "type", "name"
    # ]

    # type == "incident"      always
    # name == incident_type

    columns = [
        'created', 'incident_type', 'threat_actor', 'location',
        'sector', 'description', 'external_references'
    ]

    with open(output_filename, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()

        for obj in objects:
            row = {}
            grah = obj["type"]
            comp = obj["created"]
            # if grah == "incident":
            print(grah)
            for col in columns:
                val = obj.get(col, '')
                if isinstance(val, (list, dict)):
                    if col == "location":
                        val = val["country"]
                    elif col == "external_references":
                        if val[0]["source_name"] == "Reference":
                            val = val[0]["url"]
                    else:
                        val = json.dumps(val)
                else:
                    if col == "created":
                        val = extract_date_datetime(val)
                row[col] = val
            writer.writerow(row)
