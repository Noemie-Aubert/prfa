import requests
import csv
import json

from datetime import datetime
import pycountry

def get_country_code(country_name):
    country_name = country_name.strip()

    custom_mapping = {
        'USA': 'US',
        'UK': 'GB',
        'South Korea': 'KR',
        'Russia': 'RU',
        'Iran': 'IR',
        'Macedonia': 'MK',
        'U.S. Virgin Islands': 'VI',
        'United States': 'US',
        'the US': 'US',
        'Turkey': 'TR',
        'UAE': 'AE',
        'Libanon': 'LB',
        'Vietman': 'VN',
        'Trinidad & Tobago': 'TT',
        'Geoje-si': 'KR'
    }

    if country_name in custom_mapping:
        return custom_mapping[country_name]

    try:
        return pycountry.countries.search_fuzzy(country_name)[0].alpha_2
    except LookupError:
        return None

def read_csv_file(file_path):
    data = []
    with open(file_path, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)
        for row in reader:
            data.append(row)
    return data

def extract_date_datetime(date_string):
    try:
        dt = datetime.strptime(date_string, "%Y-%m-%dT%H:%M:%SZ")
        return dt.strftime("%Y%m%d")
    except ValueError:
        return date_string.split('T')[0].replace('-', '')


def month_to_number(month):
    month = month.lower()
    if month == "january":
        return "01"
    elif month == "february":
        return "02"
    elif month == "march":
        return "03"
    elif month == "april":
        return "04"
    elif month == "may":
        return "05"
    elif month == "june":
        return "06"
    elif month == "july":
        return "07"
    elif month == "august":
        return "08"
    elif month == "september":
        return "09"
    elif month == "october":
        return "10"
    elif month == "november":
        return "11"
    elif month == "december":
        return "12"
    elif month == "null":
        return "NULL"

def write_incidents_to_csv(result, filename="output.csv"):
    fieldnames = [
        "year", "month", "day", "description", "incident_location",
        "victim_country", "attacker_country", "attacker_group",
        "attacker_category", "incident_type", "sector", "sector_category"
    ]

    with open(filename, mode='w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

        writer.writeheader()

        writer.writerows(result)
