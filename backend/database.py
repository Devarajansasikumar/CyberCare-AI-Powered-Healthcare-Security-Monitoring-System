import mysql.connector
from mysql.connector import Error

class Database:
    def __init__(self):
        self.host = 'localhost'
        self.user = 'root'
        self.password = ''  # Empty password
        self.database = 'cybercare'
        self.port = 3308  # MySQL port
        
    def get_connection(self):
        try:
            connection = mysql.connector.connect(
                host=self.host,
                user=self.user,
                password=self.password,
                database=self.database,
                port=self.port
            )
            return connection
        except Error as e:
            print(f"Database connection error: {e}")
            return None
    
    def execute_query(self, query, params=None):
        connection = self.get_connection()
        if connection:
            try:
                cursor = connection.cursor(dictionary=True)
                cursor.execute(query, params or ())
                connection.commit()
                return cursor.lastrowid
            except Error as e:
                print(f"Query execution error: {e}")
                return None
            finally:
                cursor.close()
                connection.close()
    
    def fetch_all(self, query, params=None):
        connection = self.get_connection()
        if connection:
            try:
                cursor = connection.cursor(dictionary=True)
                cursor.execute(query, params or ())
                result = cursor.fetchall()
                return result
            except Error as e:
                print(f"Fetch error: {e}")
                return []
            finally:
                cursor.close()
                connection.close()
        return []
    
    def fetch_one(self, query, params=None):
        connection = self.get_connection()
        if connection:
            try:
                cursor = connection.cursor(dictionary=True)
                cursor.execute(query, params or ())
                result = cursor.fetchone()
                return result
            except Error as e:
                print(f"Fetch error: {e}")
                return None
            finally:
                cursor.close()
                connection.close()
        return None
