
import pandas as pd
import sqlite3

# Load the CSV file into a pandas DataFrame
df = pd.read_csv('/Users/ebrahim/Documents/Junaid/row_members_template.csv')

# Connect to the SQLite database
conn = sqlite3.connect('/Users/ebrahim/Documents/Junaid/row_members.db')

# Drop the existing table to avoid duplicates
conn.execute('DROP TABLE IF EXISTS members')

# Create the table with the correct schema
conn.execute('''
CREATE TABLE members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_status TEXT,
    company TEXT,
    country TEXT,
    level TEXT,
    chapter TEXT,
    categories TEXT,
    contact_name TEXT,
    contact_title TEXT,
    tel TEXT,
    contact_email TEXT,
    website TEXT,
    linkedin TEXT,
    company_description TEXT,
    market_segment TEXT,
    hq_location TEXT,
    outreach_angle TEXT
)
''')

# Rename the columns in the DataFrame to match the database schema
df = df.rename(columns={
    'Company': 'company',
    'Status': 'member_status',
    'Country': 'country',
    'Website': 'website',
    'HQ Location': 'hq_location',
    'Market Segment': 'market_segment',
    'Contact Name': 'contact_name',
    'Contact Title': 'contact_title',
    'Contact Email': 'contact_email',
    'LinkedIn': 'linkedin',
    'Description': 'company_description',
    'Outreach Angle': 'outreach_angle'
})

# Insert the data into the database
df.to_sql('members', conn, if_exists='append', index=False)

# Commit the changes and close the connection
conn.commit()
conn.close()
