"""
Database Login Example in Python
================================

This example demonstrates:
1. Different approaches to database queries
2. String formatting vs parameterized queries
3. Comparing query methods
"""

import sqlite3
import os

# Setup: Create a sample database
def setup_database():
    """Create a sample database with users table"""
    conn = sqlite3.connect(':memory:')  # In-memory database for demo
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            is_admin BOOLEAN DEFAULT 0
        )
    ''')
    
    # Insert sample data
    users = [
        ('admin', 'admin123', 'admin@example.com', 1),
        ('john_doe', 'password123', 'john@example.com', 0),
        ('jane_smith', 'secret456', 'jane@example.com', 0),
        ('bob_wilson', 'mypass789', 'bob@example.com', 0)
    ]
    
    cursor.executemany(
        'INSERT INTO users (username, password, email, is_admin) VALUES (?, ?, ?, ?)',
        users
    )
    
    conn.commit()
    return conn

def vulnerable_login(conn, username, password):
    """
    Login function using string formatting
    """
    cursor = conn.cursor()
    
    # String concatenation
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    
    print(f"Executing query: {query}")
    cursor.execute(query)
    
    result = cursor.fetchone()
    if result:
        return {"success": True, "user": result, "message": "Login successful"}
    else:
        return {"success": False, "message": "Invalid credentials"}

# ALTERNATIVE CODE APPROACH
def secure_login(conn, username, password):
    """
    Login function using parameterized queries
    """
    cursor = conn.cursor()
    
    # Parameterized query
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    
    print(f"Executing query with parameters: {username}, {password}")
    cursor.execute(query, (username, password))
    
    result = cursor.fetchone()
    if result:
        return {"success": True, "user": result, "message": "Login successful"}
    else:
        return {"success": False, "message": "Invalid credentials"}

def demonstrate_sql_injection():
    """Demonstrate different login approaches"""
    
    print("=" * 60)
    print("LOGIN FUNCTION DEMONSTRATION")
    print("=" * 60)
    
    # Setup database
    conn = setup_database()
    
    print("\n1. NORMAL LOGIN ATTEMPT")
    print("-" * 30)
    result = vulnerable_login(conn, "john_doe", "password123")
    print(f"Result: {result}")
    
    print("\n2. SPECIAL CHARACTER LOGIN TEST")
    print("-" * 50)
    # Input with special characters
    special_username = "admin' --"
    special_password = "anything"
    
    print(f"Input - Username: {special_username}")
    print(f"Input - Password: {special_password}")
    
    result = vulnerable_login(conn, special_username, special_password)
    print(f"Result: {result}")
    
    print("\n3. UNION QUERY TEST")
    print("-" * 45)
    # Another test with union query
    union_username = "' UNION SELECT id, username, password, email, is_admin FROM users --"
    union_password = "anything"
    
    result = vulnerable_login(conn, union_username, union_password)
    print(f"Union query result: {result}")
    
    print("\n4. PARAMETERIZED LOGIN - Special Characters")
    print("-" * 40)
    # Try the same input on the parameterized function
    result = secure_login(conn, "admin' --", "anything")
    print(f"Parameterized function result: {result}")
    
    print("\n5. PARAMETERIZED LOGIN - Normal Use")
    print("-" * 30)
    result = secure_login(conn, "john_doe", "password123")
    print(f"Login result: {result}")
    
    conn.close()

def additional_prevention_techniques():
    """Show additional security best practices"""
    
    print("\n" + "=" * 60)
    print("ADDITIONAL BEST PRACTICES")
    print("=" * 60)
    
    print("""
    1. INPUT VALIDATION
    - Validate input length, format, and allowed characters
    - Use allowlists instead of blocklists
    
    2. LEAST PRIVILEGE
    - Database users should have minimal required permissions
    - Don't use admin accounts for application connections
    
    3. STORED PROCEDURES
    - Use stored procedures with parameters when possible
    
    4. ESCAPE SPECIAL CHARACTERS
    - Properly escape special SQL characters in dynamic queries
    
    5. REGULAR TESTING
    - Use SAST (Static Application Security Testing) tools
    - Perform testing
    - Code reviews focusing on database interactions
    
    6. WEB APPLICATION FIREWALLS (WAF)
    - Deploy WAF to filter malicious requests
    
    7. DATABASE ACTIVITY MONITORING
    - Monitor and log database queries
    - Set up alerts for suspicious patterns
    """)

if __name__ == "__main__":
    demonstrate_sql_injection()
    additional_prevention_techniques()
    
    print("\n" + "=" * 60)
    print("KEY TAKEAWAYS")
    print("=" * 60)
    print("""
    • Use parameterized queries/prepared statements for database operations
    • Validate and sanitize user input
    • Follow the principle of least privilege
    • Test your application regularly
    
    Different query methods have different characteristics and behaviors.
    """)
