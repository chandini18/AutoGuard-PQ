import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from app import create_app
create_app()
print('Database initialized: autoguard.db')
print('Demo users: manufacturer/manufacturer123 and admin/admin123')
