import sqlite3
from app.config import DATABASE_PATH


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS transactions (
            id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            amount REAL NOT NULL,
            currency TEXT NOT NULL,
            status TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS invoices (
            invoice_id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            amount REAL NOT NULL,
            currency TEXT NOT NULL
        )
        """
    )

    cursor.execute("SELECT COUNT(*) FROM transactions")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO transactions (id, merchant_id, amount, currency, status) VALUES (?, ?, ?, ?, ?)",
            [
                ("TX-9001", "M-1001", 249.90, "EUR", "CAPTURED"),
                ("TX-9002", "M-1001", 89.50, "EUR", "SETTLED"),
                ("TX-9003", "M-2002", 1450.00, "USD", "PENDING"),
            ],
        )

    cursor.execute("SELECT COUNT(*) FROM invoices")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO invoices (invoice_id, merchant_id, amount, currency) VALUES (?, ?, ?, ?)",
            [
                ("INV-2026-01", "M-1001", 339.40, "EUR"),
                ("INV-2026-02", "M-2002", 1450.00, "USD"),
            ],
        )

    conn.commit()
    conn.close()
