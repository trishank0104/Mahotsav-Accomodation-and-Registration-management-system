# Full Flask Backend with Role-Based Access Control for Accommodation Allotment
from flask import Flask, request, jsonify
from flask_mysqldb import MySQL
from flask_cors import CORS
from flask_bcrypt import Bcrypt
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity, get_jwt
from flask import render_template
import traceback
from datetime import timedelta, timedelta
from dotenv import load_dotenv
import os

load_dotenv()



app = Flask(__name__)
CORS(app, supports_credentials=True)

# Configure MySQL and JWT
# --- Corrected Configuration Section ---
# Configure for Accommodation DB (AMS)
app.config['MYSQL_HOST'] = os.getenv('DB_HOST_AMS')
app.config['MYSQL_USER'] = os.getenv('DB_USER_AMS')
app.config['MYSQL_PASSWORD'] = os.getenv('DB_PASSWORD_AMS')
app.config['MYSQL_DB'] = os.getenv('DB_NAME_AMS')

# Configure for Competition DB (CMS)
app.config['MYSQL_HOST_CMS'] = os.getenv('DB_HOST_CMS')
app.config['MYSQL_USER_CMS'] = os.getenv('DB_USER_CMS')
app.config['MYSQL_PASSWORD_CMS'] = os.getenv('DB_PASSWORD_CMS')
app.config['MYSQL_DB_CMS'] = os.getenv('DB_NAME_CMS')

# Configure JWT Secret Key
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY')
# --- Helper function to get a CMS DB connection and cursor ---
# This function will create a new connection to the CMS database each time it's called.
# It's important to close the cursor and connection after use (as shown in previous examples).
def get_cms_cursor():
    import MySQLdb.cursors # Ensure this import is at the top of your file

    conn = MySQLdb.connect(
        host=app.config['MYSQL_HOST_CMS'],
        user=app.config['MYSQL_USER_CMS'],
        password=app.config['MYSQL_PASSWORD_CMS'],
        database=app.config['MYSQL_DB_CMS'],
        cursorclass=MySQLdb.cursors.DictCursor # Using DictCursor for convenient access to column names
    )
    return conn, conn.cursor()



mysql = MySQL(app)
bcrypt = Bcrypt(app)
jwt = JWTManager(app)




@app.route('/')
def index():
    return render_template('login.html')

@app.route('/admin_dashboard.html')
def admin_dashboard():
    return render_template('admin_dashboard.html')

@app.route('/user_dashboard.html')
def user_dashboard():
    return render_template('user_dashboard.html')

@app.route('/allotment_dashboard.html')
def allotment_dashboard():
    return render_template('allotment_dashboard.html')
# Custom decorator to check roles
def role_required(*roles):
    def wrapper(fn):
        @jwt_required()
        def decorator(*args, **kwargs):
            claims = get_jwt()
            if claims.get('role') not in roles:
                return jsonify({'error': 'Access forbidden: insufficient role'}), 403
            return fn(*args, **kwargs)
        decorator.__name__ = fn.__name__
        return decorator
    return wrapper




# Setup Admin
@app.route('/setup-admin', methods=['POST'])
def setup_admin():
    try:
        data = request.get_json() or {}
        admin_name = data.get('username', 'admin')
        email = data.get('email', 'admin123@gmail.com')
        password = data.get('password', 'admin123')

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT email FROM admins WHERE email = %s", (email,))
        if cursor.fetchone():
            return jsonify({"error": "Admin already exists"}), 409

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        cursor.execute("INSERT INTO admins (admin_name, email, password) VALUES (%s, %s, %s)", (admin_name, email, hashed_password))
        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "Admin created successfully"}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Setup Allotment User
@app.route('/setup-allotment-user', methods=['POST'])
def setup_allotment_user():
    try:
        data = request.get_json() or {}
        name = data.get('username', 'allotment_user')
        email = data.get('email', 'allotment123@gmail.com')
        password = data.get('password', 'allotment123')

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT email FROM allotment_users WHERE email = %s", (email,))
        if cursor.fetchone():
            return jsonify({"error": "Allotment user already exists"}), 409

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        cursor.execute("INSERT INTO allotment_users (name, email, password) VALUES (%s, %s, %s)", (name, email, hashed_password))
        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "Allotment user created successfully"}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Setup Normal User
@app.route('/setup-user', methods=['POST'])
def setup_user():
    try:
        data = request.get_json() or {}
        name = data.get('username', 'user')
        email = data.get('email', 'user123@gmail.com')
        password = data.get('password', 'user123')

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT user_email FROM users WHERE user_email = %s", (email,))
        if cursor.fetchone():
            return jsonify({"error": "User already exists"}), 409

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        cursor.execute("INSERT INTO users (user_name, user_email, password) VALUES (%s, %s, %s)", (name, email, hashed_password))
        mysql.connection.commit()
        cursor.close()

        return jsonify({"message": "User created successfully"}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


#login route
@app.route('/login', methods=['POST'])
def login_post():
    try:
        data = request.get_json()
        email = data['email']
        password = data['password']
        # The frontend should now send a 'system_type' to indicate which system (AMS or CMS) the login attempt is for.
        system_type = data['system_type'] # e.g., 'accommodation' or 'competition'
        # The 'role_category_from_request' helps in choosing the right table within a system (e.g., 'user', 'admin', 'allotment' for AMS, or 'registrar' for CMS which covers both Registrar and Reg_Admin)
        role_category_from_request = data.get('role', 'user') # Default to 'user' if not specified

        user_id = None
        user_name = None
        user_email = None
        hashed_password_from_db = None
        final_role_for_jwt = None # This will be the specific role included in the JWT token

        if system_type == 'accommodation':
            # Use the AMS database connection
            cursor_ams = mysql.connection.cursor()
            if role_category_from_request == 'user':
                cursor_ams.execute("SELECT user_id, user_name, user_email, password FROM users WHERE user_email = %s", (email,))
                user_data = cursor_ams.fetchone()
                if user_data:
                    user_id, user_name, user_email, hashed_password_from_db = user_data
                    final_role_for_jwt = 'user'
            elif role_category_from_request == 'admin':
                # This checks the 'admins' table in AMS. If you've refined roles here (e.g., 'Accommodation_Admin'),
                # you might need to fetch the specific role from that table's column too, similar to CMS.
                cursor_ams.execute("SELECT id, admin_name, email, password FROM admins WHERE email = %s", (email,))
                user_data = cursor_ams.fetchone()
                if user_data:
                    user_id, user_name, user_email, hashed_password_from_db = user_data
                    final_role_for_jwt = 'admin' # Could be 'Accommodation_Admin' if AMS admins table was modified
            elif role_category_from_request == 'allotment':
                cursor_ams.execute("SELECT id, name, email, password FROM allotment_users WHERE email = %s", (email,))
                user_data = cursor_ams.fetchone()
                if user_data:
                    user_id, user_name, user_email, hashed_password_from_db = user_data
                    final_role_for_jwt = 'allotment'
            cursor_ams.close() # Close AMS cursor

        elif system_type == 'competition':
            # Use the CMS database connection
            conn_cms, cursor_cms = get_cms_cursor()
            # For competition users, we query the 'Volunteers' table using 'username' as the login identifier
            cursor_cms.execute("SELECT volunteer_id, username, name, password_hash, role FROM Volunteers WHERE username = %s", (email,))
            comp_user_data = cursor_cms.fetchone() # This will be a dictionary due to DictCursor
            if comp_user_data:
                user_id = comp_user_data['volunteer_id']
                user_name = comp_user_data['name'] # Get name for response
                user_email = comp_user_data['username'] # Use username as email for response consistency
                hashed_password_from_db = comp_user_data['password_hash']
                final_role_for_jwt = comp_user_data['role'] # This will be 'Registration_Admin' or 'Registrar'
            cursor_cms.close() # Close CMS cursor
            conn_cms.close() # Close CMS connection

        else:
            return jsonify({"error": "Invalid system type specified"}), 400

        # Check if user data was found and password matches
        if not user_id or not bcrypt.check_password_hash(hashed_password_from_db, password):
            return jsonify({"error": "Invalid credentials"}), 401

        # Create JWT token with the specific role and system type
        token = create_access_token(
            identity=str(user_id),
            additional_claims={"role": final_role_for_jwt, "system": system_type}, # Add system type to claims
            expires_delta=timedelta(hours=3)
        )
        return jsonify({
            "message": "Login successful",
            "token": token,
            "role": final_role_for_jwt,
            "id": user_id,
            "system": system_type,
            "name": user_name, # Include user's name for frontend display
            "email": user_email # Include user's email/username for frontend display
        }), 200

    except Exception as e:
        # General error handling, ensure any open CMS connection is closed on error
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback() # If a transaction was started implicitly or explicitly
            conn_cms.close()
        # For mysql_ams, Flask-MySQLdb handles connection management, but explicit rollback can be added if needed
        # mysql_ams.connection.rollback() # If you want to explicitly rollback AMS transactions on login error
        return jsonify({"error": str(e)}), 500

# Admin adds block
@app.route('/add-block', methods=['POST'])
@role_required('admin')
def add_block():
    data = request.get_json()
    block_name = data['block_name']

    cursor = mysql.connection.cursor()
    cursor.execute("INSERT INTO blocks (block_name) VALUES (%s)", (block_name,))
    mysql.connection.commit()
    return jsonify({"message": "Block added successfully"})

# Admin adds room
@app.route('/add-room', methods=['POST'])
@role_required('admin')
def add_room():
    data = request.get_json()
    block = data['block']
    room_no = data['room_no']
    capacity = int(data['capacity'])
    vacancy = int(data['vacancy'])
    gender = data['gender']

    cursor = mysql.connection.cursor()
    cursor.execute("INSERT INTO rooms (room_no, block, capacity, vacancy, gender) VALUES (%s, %s, %s, %s, %s)",
                   (room_no, block, capacity, capacity, gender))
    mysql.connection.commit()
    return jsonify({"message": "Room added successfully"})



# User generates token and enters participants
@app.route('/generate-token', methods=['POST'])
@role_required('user')
def generate_token():
    try:
        data = request.get_json()
        gender = data.get('gender')
        participants = data.get('participants')  # list of participant names
        check_in = data.get('check_in_date')
        check_out = data.get('check_out_date')

        if not all([gender, participants, check_in, check_out]):
            return jsonify({"error": "Missing required fields"}), 400

        if not isinstance(participants, list) or not all(isinstance(p, str) for p in participants):
            return jsonify({"error": "Participants should be a list of names"}), 400

        count = len(participants)

        cursor = mysql.connection.cursor()

        # Insert into tokens table
        cursor.execute("""
            INSERT INTO tokens (for_gender, count, check_in_date, check_out_date)
            VALUES (%s, %s, %s, %s)
        """, (gender, count, check_in, check_out))
        token_id = cursor.lastrowid

        # Insert participants linked to this token
        for participant in participants:
            cursor.execute("""
                INSERT INTO participants (token_id, participant_name)
                VALUES (%s, %s)
            """, (token_id, participant))

        mysql.connection.commit()
        return jsonify({"message": "Token generated", "token_id": token_id}), 201

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({"error": str(e)}), 500


# Token Details
@app.route('/token/<token_id>', methods=['GET'])
@jwt_required()
def get_token_details(token_id):
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM tokens WHERE token_id = %s", (token_id,))
    token = cursor.fetchone()
    if token:
        return jsonify(token)
    else:
        return jsonify({'error': 'Token not found'}), 404

# Blocks
@app.route('/blocks', methods=['GET'])
@jwt_required()
def get_all_blocks():
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM blocks")
    blocks = cursor.fetchall()
    return jsonify(blocks)

# rooms
@app.route('/rooms', methods=['GET'])
@jwt_required()
def get_rooms_by_block():
    block = request.args.get('block')
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM rooms WHERE block = %s", (block,))
    rooms = cursor.fetchall()
    return jsonify(rooms)

# Rooms by Block and Token
@app.route('/rooms/<block_name>/<token_id>', methods=['GET'])
@jwt_required()
def get_available_rooms(block_name, token_id):
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT for_gender FROM tokens WHERE token_id = %s", (token_id,))
    result = cursor.fetchone()
    if not result:
        return jsonify({'error': 'Invalid token ID'}), 404

    gender = result[0]
    cursor.execute("SELECT * FROM rooms WHERE block = %s AND gender = %s AND vacancy > 0", (block_name, gender))
    rooms = cursor.fetchall()
    return jsonify(rooms)

@app.route('/allot-room', methods=['POST'])
@role_required('admin', 'allotment')
def allot_room():
    try:
        data = request.get_json()
        token_id = data.get('token_id')
        room_no = data.get('room_no')

        if not token_id or not room_no:
            return jsonify({"error": "Missing token_id or room_no"}), 400

        cursor = mysql.connection.cursor()

        # 1. Get group count from token
        cursor.execute("SELECT count FROM tokens WHERE token_id = %s", (token_id,))
        token = cursor.fetchone()
        if not token:
            return jsonify({"error": "Invalid token ID"}), 404
        group_count = token[0]

        # 2. Check room vacancy
        cursor.execute("SELECT vacancy FROM rooms WHERE room_no = %s", (room_no,))
        room = cursor.fetchone()
        if not room:
            return jsonify({"error": "Room not found"}), 404

        vacancy = room[0]
        if vacancy < group_count:
            return jsonify({"error": f"Room only has {vacancy} beds left, but token requires {group_count}"}), 400

        # 3. Update token and room vacancy
        cursor.execute("UPDATE tokens SET room_allotted = %s WHERE token_id = %s", (room_no, token_id))
        cursor.execute("UPDATE rooms SET vacancy = vacancy - %s WHERE room_no = %s", (group_count, room_no))
        mysql.connection.commit()

        return jsonify({"message": f"Room {room_no} allotted to token {token_id}"}), 200

    except Exception as e:
        mysql.connection.rollback()
        return jsonify({"error": str(e)}), 500


@app.route('/login', methods=['GET'])
def login_get():
    return render_template('login.html')


@app.route('/setup-competition-user', methods=['POST'])
# This route can be protected if desired, e.g., by an existing AMS admin role,
# or left open for initial setup. For first-time setup, it's often left open
# or secured via other means (e.g., only accessible from localhost or specific network).
# @role_required('admin') # Uncomment if you want to restrict who can create these users
def setup_competition_user():
    try:
        data = request.get_json() or {}
        username = data.get('username') # Using username as unique identifier for CMS users
        name = data.get('name')
        password = data.get('password')
        # The 'role' can be 'Registrar' or 'Registration_Admin'. Default to 'Registrar'
        role = data.get('role', 'Registrar')

        if not all([username, name, password]):
            return jsonify({"error": "Missing required fields (username, name, password)"}), 400

        # Validate the provided role
        if role not in ['Registrar', 'Registration_Admin']:
            return jsonify({"error": "Invalid role specified. Must be 'Registrar' or 'Registration_Admin'"}), 400

        conn_cms, cursor_cms = get_cms_cursor() # Get CMS database connection
        
        # Check if a user with this username already exists in the Volunteers table
        cursor_cms.execute("SELECT username FROM Volunteers WHERE username = %s", (username,))
        if cursor_cms.fetchone():
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"error": f"Competition user '{username}' already exists"}), 409

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        
        # Insert the new volunteer (competition user) into the Volunteers table
        cursor_cms.execute("""
            INSERT INTO Volunteers (username, name, password_hash, role)
            VALUES (%s, %s, %s, %s)
        """, (username, name, hashed_password, role))
        
        conn_cms.commit() # Commit the transaction
        cursor_cms.close()
        conn_cms.close()

        return jsonify({"message": f"Competition user '{username}' with role '{role}' created successfully"}), 201
    except Exception as e:
        # Proper error handling and rollback for CMS DB
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500
    
@app.route('/api/competition/categories', methods=['GET'])
@role_required('Registrar', 'Registration_Admin')
def get_competition_categories():
    """
    Retrieves a structured list of unique categories and their subcategories
    from the Competitions table.
    """
    try:
        conn_cms, cursor_cms = get_cms_cursor()
        
        # Query for distinct pairs of category and subcategory
        cursor_cms.execute("""
            SELECT DISTINCT category, subcategory
            FROM Competitions
            WHERE category IS NOT NULL AND subcategory IS NOT
            NULL ORDER BY category, subcategory
        """)
        
        db_results = cursor_cms.fetchall()
        
        cursor_cms.close()
        conn_cms.close()

        # Structure the data for the frontend
        # The desired format is: { "Culturals": ["Music", "Dance"], "Sports": ["Team Events"] }
        structured_categories = {}
        for row in db_results:
            category = row['category']
            subcategory = row['subcategory']
            if category not in structured_categories:
                structured_categories[category] = []
            structured_categories[category].append(subcategory)

        if not structured_categories:
            return jsonify({"message": "No categories found in the database."}), 404

        return jsonify(structured_categories), 200

    except Exception as e:
        traceback.print_exc()
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": "An internal error occurred while fetching categories."}), 500
# Final corrected version of the function
@app.route('/api/competition/competitions', methods=['GET'])
@role_required('Registrar', 'Registration_Admin')
def get_all_competition_events():
    """
    Retrieves all available competitions (events) from the database.
    """
    try:
        conn_cms, cursor_cms = get_cms_cursor()

        cursor_cms.execute("""
            SELECT 
                event_id, event_name, description, rules, 
                event_date, event_time, venue, is_team_event, 
                min_members, max_members,
                category, subcategory
            FROM competitions
            ORDER BY category ASC, subcategory ASC, event_date ASC, event_time ASC
        """)

        events = cursor_cms.fetchall()

        cursor_cms.close()
        conn_cms.close()

        # --- START: NEW FIX ---
        # This loop converts special Python objects (date, time) into simple strings
        # that can be sent as JSON.
        for event in events:
            # Convert 'event_time' (timedelta) to a string like "14:30:00"
            if 'event_time' in event and isinstance(event['event_time'], timedelta):
                event['event_time'] = str(event['event_time'])

            # Convert 'event_date' (date object) to a string like "2025-07-20"
            if 'event_date' in event and hasattr(event['event_date'], 'isoformat'):
                event['event_date'] = event['event_date'].isoformat()
        # --- END: NEW FIX ---

        if not events:
            return jsonify({"message": "No competitions (events) found."}), 404

        return jsonify(events), 200

    except Exception as e:
        traceback.print_exc() 
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": "An internal error occurred. Check server logs."}), 500
@app.route('/api/competition/competitions', methods=['POST'])
@role_required('Registration_Admin')
def add_competition():
    try:
        data = request.get_json()
        event_name = data['competition_name'] # From frontend JSON
        description = data.get('description')
        rules = data.get('rules')
        event_date = data.get('competition_date') # From frontend JSON
        event_time = data.get('competition_time') # From frontend JSON
        venue = data.get('venue')
        is_team_event = data.get('is_team_event', False)
        min_members = data.get('min_members', 1)
        max_members = data.get('max_members', 1)
        
        # --- NEW FIELDS ---
        category = data.get('category')
        subcategory = data.get('subcategory')
        # --- END NEW FIELDS ---

        if not event_name:
            return jsonify({"error": "Competition name is required"}), 400

        conn_cms, cursor_cms = get_cms_cursor()

        cursor_cms.execute("""
            INSERT INTO Competitions (
                event_name, description, rules, event_date, event_time,
                venue, is_team_event, min_members, max_members,
                category, subcategory  -- Added new columns here
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (
            event_name, description, rules, event_date, event_time,
            venue, is_team_event, min_members, max_members,
            category, subcategory  # Added new values here
        ))

        conn_cms.commit()
        new_competition_id = cursor_cms.lastrowid
        cursor_cms.close()
        conn_cms.close()

        return jsonify({
            "message": "Competition added successfully",
            "competition_id": new_competition_id,
            "competition_name": event_name,
            "category": category,
            "subcategory": subcategory
        }), 201

    except KeyError as e:
        return jsonify({"error": f"Missing field in request data: {e}"}), 400
    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500

    
@app.route('/api/competition/competitions/<int:competition_id>', methods=['DELETE'])
@role_required('Registration_Admin')
def delete_competition(competition_id):
    try:
        conn_cms, cursor_cms = get_cms_cursor()
        # Start a transaction to ensure atomicity of deletions across related tables
        conn_cms.begin()

        # 1. Check if the competition (event) exists using event_id
        cursor_cms.execute("SELECT event_id FROM Competitions WHERE event_id = %s", (competition_id,))
        if cursor_cms.fetchone() is None:
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"message": "Competition (event) not found."}), 404

        # 2. Get all team_ids associated with this competition (event_id)
        # These teams need to be deleted, and their members/registrations first
        cursor_cms.execute("SELECT team_id FROM Teams WHERE event_id = %s", (competition_id,))
        team_ids = [row['team_id'] for row in cursor_cms.fetchall()]

        # 3. Delete from Registrations table
        # Delete registrations directly linked to this event_id (for individual registrations)
        # OR registrations linked via teams that belong to this event
        registration_delete_query = "DELETE FROM Registrations WHERE event_id = %s"
        registration_delete_params = [competition_id]

        if team_ids:
            # If there are teams, also delete registrations for those teams
            # The MySQL connector requires a specific format for IN clause with multiple values
            # (e.g., IN (val1, val2, ...))
            registration_delete_query += " OR team_id IN ({})".format(','.join(['%s'] * len(team_ids)))
            registration_delete_params.extend(team_ids)

        cursor_cms.execute(registration_delete_query, tuple(registration_delete_params))

        # 4. Delete from TeamMembers table for teams in this competition (event)
        if team_ids:
            # Similar to registrations, format for IN clause
            cursor_cms.execute("DELETE FROM TeamMembers WHERE team_id IN ({})".format(','.join(['%s'] * len(team_ids))), tuple(team_ids))

        # 5. Delete from Teams table that belong to this competition (event_id)
        cursor_cms.execute("DELETE FROM Teams WHERE event_id = %s", (competition_id,))

        # 6. Finally, delete the Competition (event) itself from the Competitions table
        cursor_cms.execute("DELETE FROM Competitions WHERE event_id = %s", (competition_id,))

        conn_cms.commit() # Commit the transaction if all deletions are successful
        rows_affected_event = cursor_cms.rowcount # Check if the event itself was deleted
        cursor_cms.close()
        conn_cms.close()

        if rows_affected_event == 0:
            return jsonify({"message": "Competition (event) not found or no changes made."}), 404
        return jsonify({"message": "Competition (event) and all associated data deleted successfully"}), 200

    except Exception as e:
        # Rollback the transaction in case of any error
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500

@app.route('/api/competition/register', methods=['POST'])
@role_required('Registrar')
def register_participant():
    """
    Allows a Registrar to register participants for an event.
    Handles both individual and team registrations.
    Requires a Registrar JWT token.
    """
    try:
        data = request.get_json()
        event_id = data.get('event_id')
        
        # Get the volunteer_id of the Registrar from the JWT token
        current_user_id = get_jwt_identity() # This is 'volunteer_id' from the login process
        
        if not event_id:
            return jsonify({"error": "Event ID is required."}), 400

        conn_cms, cursor_cms = get_cms_cursor()
        conn_cms.begin() # Start transaction

        # 1. Fetch event details to check type (individual/team) and member limits
        cursor_cms.execute("""
            SELECT is_team_event, min_members, max_members, event_name
            FROM Competitions
            WHERE event_id = %s
        """, (event_id,))
        event_details = cursor_cms.fetchone()

        if not event_details:
            conn_cms.rollback()
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"error": "Event not found."}), 404

        is_team_event = event_details['is_team_event']
        min_members = event_details['min_members']
        max_members = event_details['max_members']
        event_name = event_details['event_name']

        if is_team_event: # Team Event Registration
            team_name = data.get('team_name')
            team_members = data.get('team_members') # List of dicts: [{'mh_id', 'name', 'college_name'}, ...]

            if not team_name or not team_members:
                conn_cms.rollback()
                cursor_cms.close()
                conn_cms.close()
                return jsonify({"error": "Team name and team members are required for team events."}), 400

            if not (min_members <= len(team_members) <= max_members):
                conn_cms.rollback()
                cursor_cms.close()
                conn_cms.close()
                return jsonify({
                    "error": f"Team must have between {min_members} and {max_members} members."
                }), 400

            # Check for duplicate team name for this event
            cursor_cms.execute("SELECT team_id FROM Teams WHERE team_name = %s AND event_id = %s", (team_name, event_id))
            if cursor_cms.fetchone():
                conn_cms.rollback()
                cursor_cms.close()
                conn_cms.close()
                return jsonify({"error": f"Team '{team_name}' already registered for this event."}), 409

            # Insert into Teams table
            cursor_cms.execute("INSERT INTO Teams (team_name, event_id) VALUES (%s, %s)", (team_name, event_id))
            team_id = cursor_cms.lastrowid

            # Process each team member
            registered_member_mh_ids = set()
            for member in team_members:
                mh_id = member.get('mh_id')
                name = member.get('name')
                email = member.get('email')
                phone = member.get('phone')
                college_name = member.get('college_name')

                if not all([mh_id, name, college_name]):
                    conn_cms.rollback()
                    cursor_cms.close()
                    conn_cms.close()
                    return jsonify({"error": "Each team member must have mh_id, name, and college_name."}), 400
                
                if mh_id in registered_member_mh_ids:
                    conn_cms.rollback()
                    cursor_cms.close()
                    conn_cms.close()
                    return jsonify({"error": f"Duplicate participant MH ID '{mh_id}' within the same team."}), 400
                registered_member_mh_ids.add(mh_id)

                # Insert into Participants if not exists
                cursor_cms.execute("""
                    INSERT IGNORE INTO Participants (mh_id, name, college_name, email, phone_number) 
                    VALUES (%s, %s, %s, %s, %s)
                """, (mh_id, name, college_name, email, phone))
                
                # Insert into TeamMembers
                cursor_cms.execute("INSERT INTO TeamMembers (team_id, participant_mh_id) VALUES (%s, %s)",
                                   (team_id, mh_id))

            # Insert into Registrations table (linking event to team)
            cursor_cms.execute("""
                INSERT INTO Registrations (event_id, team_id, registered_by_volunteer_id)
                VALUES (%s, %s, %s)
            """, (event_id, team_id, current_user_id))
            
            conn_cms.commit()
            cursor_cms.close()
            conn_cms.close()

            return jsonify({
                "message": f"Team '{team_name}' successfully registered for '{event_name}'.",
                "registration_id": cursor_cms.lastrowid, # This lastrowid would be from Registrations table
                "team_id": team_id,
                "event_id": event_id
            }), 201

        else: # Individual Event Registration
            participant_mh_id = data.get('participant_mh_id')
            participant_name = data.get('participant_name')
            # Add these two lines to get the new data
            participant_email = data.get('participant_email')
            participant_phone = data.get('participant_phone')
            participant_college_name = data.get('participant_college_name')

            if not all([participant_mh_id, participant_name, participant_college_name]):
                conn_cms.rollback()
                cursor_cms.close()
                conn_cms.close()
                return jsonify({"error": "Participant mh_id, name, and college_name are required for individual events."}), 400
            
            # Check for duplicate registration for individual event
            cursor_cms.execute("""
                SELECT registration_id FROM Registrations 
                WHERE event_id = %s AND participant_mh_id = %s
            """, (event_id, participant_mh_id))
            if cursor_cms.fetchone():
                conn_cms.rollback()
                cursor_cms.close()
                conn_cms.close()
                return jsonify({
                    "error": f"Participant '{participant_mh_id}' already registered for individual event '{event_name}'."
                }), 409

            # Insert into Participants if not exists
            cursor_cms.execute("""
                INSERT IGNORE INTO Participants (mh_id, name, college_name, email, phone_number) 
                VALUES (%s, %s, %s, %s, %s)
            """, (participant_mh_id, participant_name, participant_college_name, participant_email, participant_phone))
            
            
            # Insert into Registrations table (linking event to individual participant)
            cursor_cms.execute("""
                INSERT INTO Registrations (event_id, participant_mh_id, registered_by_volunteer_id)
                VALUES (%s, %s, %s)
            """, (event_id, participant_mh_id, current_user_id))

            conn_cms.commit()
            registration_id = cursor_cms.lastrowid
            cursor_cms.close()
            conn_cms.close()

            return jsonify({
                "message": f"Participant '{participant_name}' successfully registered for '{event_name}'.",
                "registration_id": registration_id,
                "event_id": event_id,
                "participant_mh_id": participant_mh_id
            }), 201

    except KeyError as e:
        if 'conn_cms' in locals() and conn_cms.open: conn_cms.rollback(); conn_cms.close()
        return jsonify({"error": f"Missing field in request data: {e}"}), 400
    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500
    
@app.route('/api/competition/events/<int:event_id>/participants', methods=['GET'])
@role_required('Registrar', 'Registration_Admin')
def get_event_participants(event_id):
    """
    Retrieves participants for a specific event.
    For individual events, lists participants directly.
    For team events, lists teams and their members.
    Accessible by Registrar and Registration Admin.
    """
    try:
        conn_cms, cursor_cms = get_cms_cursor()

        # 1. Check if event exists and if it's a team event
        cursor_cms.execute("SELECT event_name, is_team_event FROM competitions WHERE event_id = %s", (event_id,))
        event_details = cursor_cms.fetchone()

        if not event_details:
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"message": "Event not found."}), 404

        event_name = event_details['event_name']
        is_team_event = event_details['is_team_event']
        
        response_data = {
            "event_id": event_id,
            "event_name": event_name,
            "is_team_event": bool(is_team_event), # Ensure boolean output
            "participants": []
        }

        if is_team_event:
            # For team events: fetch teams and their members
            cursor_cms.execute("""
                SELECT 
                    T.team_id, 
                    T.team_name,
                    P.mh_id AS participant_mh_id,
                    P.name AS participant_name,
                    P.email AS participant_email, 
                    P.phone_number AS participant_phone,          
                    P.college_name AS participant_college_name
                FROM Registrations AS R
                JOIN Teams AS T ON R.team_id = T.team_id
                JOIN TeamMembers AS TM ON T.team_id = TM.team_id
                JOIN Participants AS P ON TM.participant_mh_id = P.mh_id
                WHERE R.event_id = %s
                ORDER BY T.team_name, P.name
            """, (event_id,))
            
            raw_data = cursor_cms.fetchall()
            
            teams_dict = {}
            for row in raw_data:
                team_id = row['team_id']
                if team_id not in teams_dict:
                    teams_dict[team_id] = {
                        "team_id": team_id,
                        "team_name": row['team_name'],
                        "members": []
                    }
                teams_dict[team_id]["members"].append({
                    "mh_id": row['participant_mh_id'],
                    "name": row['participant_name'],
                    "email": row['participant_email'], # Add this line
                    "phone": row['participant_phone'] , # Add this line
                    "college_name": row['participant_college_name']
                })
            
            response_data["participants"] = list(teams_dict.values())

        else:
            # For individual events: fetch individual participants
            cursor_cms.execute("""
                SELECT 
                    P.mh_id, 
                    P.name, 
                    P.college_name,
                    P.email,
                    P.phone_number
                                          
                FROM Registrations AS R
                JOIN Participants AS P ON R.participant_mh_id = P.mh_id
                WHERE R.event_id = %s
                ORDER BY P.name
            """, (event_id,))
            
            individual_participants = cursor_cms.fetchall()
            response_data["participants"] = individual_participants
        
        cursor_cms.close()
        conn_cms.close()

        if not response_data["participants"]:
            return jsonify({
                "message": f"No participants found for event '{event_name}'.",
                "event_id": event_id,
                "event_name": event_name,
                "is_team_event": bool(is_team_event)
            }), 404
            
        return jsonify(response_data), 200

    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500
    

@app.route('/api/competition/issues', methods=['POST'])
@role_required('Registrar')
def raise_issue():
    """
    Allows a Registrar to raise an issue.
    Accessible by Registrar.
    """
    try:
        data = request.get_json()
        issue_description = data.get('description')
        event_id = data.get('event_id') # Optional: if the issue is related to a specific event
        
        # Get the volunteer_id of the Registrar from the JWT token
        raised_by_volunteer_id = get_jwt_identity()

        if not issue_description:
            return jsonify({"error": "Issue description is required."}), 400

        conn_cms, cursor_cms = get_cms_cursor()
        conn_cms.begin() # Start transaction

        # Insert into Issues table
        # Assuming 'Issues' table exists with columns:
        # issue_id (PK, AUTO_INCREMENT), description, raised_by_volunteer_id,
        # event_id (NULLABLE), status (default 'Open'), raised_at (default CURRENT_TIMESTAMP)
        
        cursor_cms.execute("""
            INSERT INTO Issues (description, raised_by_volunteer_id, event_id, status)
            VALUES (%s, %s, %s, 'Open')
        """, (issue_description, raised_by_volunteer_id, event_id))

        conn_cms.commit()
        new_issue_id = cursor_cms.lastrowid
        cursor_cms.close()
        conn_cms.close()

        return jsonify({
            "message": "Issue raised successfully",
            "issue_id": new_issue_id,
            "description": issue_description
        }), 201

    except KeyError as e:
        if 'conn_cms' in locals() and conn_cms.open: conn_cms.rollback(); conn_cms.close()
        return jsonify({"error": f"Missing field in request data: {e}"}), 400
    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500

@app.route('/api/competition/issues', methods=['GET'])
@role_required('Registrar', 'Registration_Admin')
def get_issues():
    """
    Retrieves all issues or filters them based on status.
    Accessible by Registrar (to view all, or their own) and Registration Admin (to view all).
    """
    try:
        conn_cms, cursor_cms = get_cms_cursor()
        
        # Optional filters
        status_filter = request.args.get('status') # e.g., 'Open', 'Resolved'
        
        query = """
            SELECT 
                I.issue_id, 
                I.description, 
                I.status, 
                I.raised_at, 
                I.resolved_at,
                I.event_id,
                V_raiser.name AS raised_by_volunteer_name,
                V_resolver.name AS resolved_by_volunteer_name
            FROM Issues AS I
            JOIN Volunteers AS V_raiser ON I.raised_by_volunteer_id = V_raiser.volunteer_id
            LEFT JOIN Volunteers AS V_resolver ON I.resolved_by_volunteer_id = V_resolver.volunteer_id
            WHERE 1=1
        """
        params = []

        if status_filter and status_filter in ['Open', 'Resolved']:
            query += " AND I.status = %s"
            params.append(status_filter)
        
        # Ordering for better readability
        query += " ORDER BY I.raised_at DESC" 
            
        cursor_cms.execute(query, tuple(params))
        issues = cursor_cms.fetchall()
        
        cursor_cms.close()
        conn_cms.close()
        
        if not issues:
            return jsonify({"message": "No issues found."}), 404
            
        return jsonify(issues), 200

    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500
    

@app.route('/api/competition/issues/<int:issue_id>/resolve', methods=['PUT'])
@role_required('Registration_Admin')
def resolve_issue(issue_id):
    """
    Allows a Registration Admin to mark an issue as 'Resolved'.
    Accessible by Registration Admin.
    """
    try:
        # Get the volunteer_id of the Registration Admin from the JWT token
        resolved_by_volunteer_id = get_jwt_identity()

        conn_cms, cursor_cms = get_cms_cursor()
        conn_cms.begin() # Start transaction

        # 1. Check if the issue exists and its current status
        cursor_cms.execute("SELECT status FROM Issues WHERE issue_id = %s", (issue_id,))
        issue_info = cursor_cms.fetchone()

        if not issue_info:
            conn_cms.rollback()
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"message": "Issue not found."}), 404
        
        if issue_info['status'] == 'Resolved':
            conn_cms.rollback()
            cursor_cms.close()
            conn_cms.close()
            return jsonify({"message": "Issue is already resolved."}), 409

        # 2. Update the issue status to 'Resolved' and set resolved_by_volunteer_id and resolved_at
        cursor_cms.execute("""
            UPDATE Issues
            SET status = 'Resolved',
                resolved_by_volunteer_id = %s,
                resolved_at = CURRENT_TIMESTAMP
            WHERE issue_id = %s
        """, (resolved_by_volunteer_id, issue_id))

        conn_cms.commit()
        rows_affected = cursor_cms.rowcount
        cursor_cms.close()
        conn_cms.close()

        if rows_affected == 0:
            # This case implies issue was not found or not updated (e.g., already resolved)
            return jsonify({"message": "Issue not updated. It might be already resolved or not found (already handled)."}), 200
        
        return jsonify({"message": "Issue resolved successfully"}), 200

    except Exception as e:
        if 'conn_cms' in locals() and conn_cms.open:
            conn_cms.rollback()
            conn_cms.close()
        return jsonify({"error": str(e)}), 500


@app.route('/registrar_dashboard.html')
 # Assuming system_type parameter in role_required
def competition_registrar_dashboard_page():
    return render_template('registrar_dashboard.html')

@app.route('/competition_admin_dashboard.html')
# Assuming system_type parameter in role_required
def competition_admin_dashboard_page():
    return render_template('registration_admin_dashboard.html')

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=5000, debug=True)