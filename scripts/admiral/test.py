from admiral import *
from mcad.scrapper import *

admiral_csv_file = "admiral.csv"
mcad_csv_file = "mcad.csv"
final_file = "final.csv"

# extract_mcad_data(mcad_csv_file)
# extract_admiral_data(admiral_csv_file)
# aggregate_admiral_mcad(final_file, admiral_csv_file, mcad_csv_file)

mcad = read_csv_file(mcad_csv_file)
for i in mcad:
    print(i)
