# CareDesk hospital-management prototype

CareDesk is a small, self-hosted web application prototype for staff accounts,
patient registration, appointment scheduling/check-in, basic encounter notes,
invoices, and an audit trail. It uses Flask and SQLite and is intended as a
starting point for development and evaluation, not for managing real patients.

## Run locally

Requires Python 3.9 or newer.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
flask --app app init-db
flask --app app create-user admin --role admin
flask --app app run
```

Open <http://127.0.0.1:5000> and sign in with the account created above.
Create staff accounts using `flask --app app create-user USERNAME --role ROLE`;
valid roles are `admin`, `clinician`, `receptionist`, and `billing`. The command
prompts for a password and stores only a password hash. Database location can be
overridden with `DATABASE_PATH`; set `CURRENCY` to the billing currency code.

The database schema is in `schema.sql`. By default the local SQLite database is
created at `instance/hospital.sqlite3` and is excluded from version control.
Back up this file using an approved encrypted backup process.

## Important limitations

This is not a complete or clinically validated hospital information system.
Do not use it with real patient information or for clinical decisions. It does
not implement medication management, allergies, orders/results, pharmacy,
laboratory, imaging, bed/ward management, insurance claims, interoperability,
patient consent, record correction/version history, or disaster recovery.
Clinical notes can be viewed by clinician/admin accounts, but this prototype
does not provide fine-grained patient-level access controls.

Before any real-world or network deployment, the hospital must select and
validate applicable privacy, health-record, accessibility, and medical-device
requirements with qualified legal, clinical, security, and compliance teams.
At minimum, a deployment needs a threat model and security review, hardened
hosting and TLS, secrets management, staff lifecycle/MFA, authorization and
access auditing, encrypted storage and tested backups, retention policies,
monitoring, incident response, data migration validation, and clinical safety
testing. The built-in Flask development server is for local evaluation only;
use an appropriately configured production WSGI server after that review.
