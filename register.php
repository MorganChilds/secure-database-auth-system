<?php
// register_fixed.php — CRUD with email-only READ/UPDATE, keeping your echo/exit style.

$DATABASE_HOST = 'localhost';
$DATABASE_USER = 'your_username';
$DATABASE_PASS = 'your_password';
$DATABASE_NAME = 'form';

$conn = new mysqli($DATABASE_HOST, $DATABASE_USER, $DATABASE_PASS, $DATABASE_NAME); // connect to DB
if ($conn->connect_error) { // check if connection failed 
    exit('Error Connecting to the DATABASE form' . $conn->connect_error); // show error and stop
}

// Require action
if (!isset($_POST['action']) || $_POST['action'] === '') { // check if action is missing 
    exit('Empty Field(s)'); // show error and stop
}

$action = strtolower(trim($_POST['action']));

// --------------------------------------------------
// lookup user + verify password + get access_level
// BEFORE doing READ / UPDATE / DELETE
// BUT NOT for CREATE
// --------------------------------------------------
if ($action !== 'create' && isset($_POST['username'], $_POST['password'])) { // only do this if not creating a new user

    if ($stmt = $conn->prepare('SELECT password, access_level FROM users WHERE username = ?')) { // prepare query to get stored password and access level
        $stmt->bind_param('s', $_POST['username']);
        $stmt->execute();
        $stmt->store_result(); // store result in memory 

        if ($stmt->num_rows === 0) { // if no matching username found for read update and delete
            $stmt->close(); // close statement
            $conn->close(); // close DB connection
            exit('No Record Found!'); 
        }

        //this part grabs the stored password and access level from the database and saves them into variables.
        $stmt->bind_result($hashed_pw, $access_level);
        $stmt->fetch();
        $stmt->close();

        // verify password
        if (!password_verify($_POST['password'], $hashed_pw)) { // compare typed password to hashed DB password
            $conn->close(); // fetch values from DB
            exit('Incorrect Password!'); // stop
        }

        // -------------- print messages --------------
        if ($access_level === 'admin') {
            echo "User can CREATE, READ, UPDATE, DELETE<br>";
        }
        else if ($access_level === 'editor') {
            echo "User can READ and UPDATE only<br>";
        }
        else if ($access_level === 'viewer') {
            echo "User can only VIEW<br>";
        }


        // enforce access rules
        if ($action === 'create' && $access_level !== 'admin') {
            exit('User is ' . $access_level . ' — can read/update only.'); // only admin can create
        }
        if ($action === 'delete' && $access_level !== 'admin') {
            exit('User is ' . $access_level . ' — can read/update only.'); // only admin can delete
        }
        if ($action === 'update' && $access_level === 'viewer') {
            exit('User is viewer — can read only.'); // viewer cannot update 
        }
        // READ allowed for all

    } else {
        $conn->close(); // close DB if query fails
        exit('Error Occurred!');
    }
}


// ----------------------- CREATE -----------------------
// here we check that all required fields for creating a user were actually sent from the form
if ($action === 'create') {
    if (!isset($_POST['username'], $_POST['password'], $_POST['email'], $_POST['access_level'], $_POST['company_name'])) {
        exit('Empty Field(s)');
    }
    // make sure none of the required fields are blank
    if ($_POST['username'] === '' || $_POST['password'] === '' || $_POST['email'] === '' || $_POST['access_level'] === '' || $_POST['company_name'] === '') {
        exit('Value Empty!');
    }

    // Duplicate check
    // check if username already exists in DB
    if ($stmt = $conn->prepare('SELECT id FROM users WHERE username = ?')) {
        $stmt->bind_param('s', $_POST['username']);
        $stmt->execute();
        $stmt->store_result();

        // if user already exists 
        if ($stmt->num_rows > 0) {
            $stmt->close();
            $conn->close();
            exit('Error: Username already exists. Try again!');
        }
        $stmt->close();
    } else {
        $conn->close();
        exit('Error Occurred!');
    }

    // the SQL statement that will insert a new record into the users table
    if ($stmt = $conn->prepare('INSERT INTO users (username, password, email, access_level, audit_log, company_name) VALUES (?, ?, ?, ?, ?, ?)')) {

        // hash password for security
        $password = password_hash($_POST['password'], PASSWORD_DEFAULT);
        // audit log message
        $logentry = "Created account on " . date("Y-m-d H:i:s");
        $stmt->bind_param('ssssss', $_POST['username'], $password, $_POST['email'], $_POST['access_level'], $logentry, $_POST['company_name']);

        // run INSERT
        if ($stmt->execute()) {
            echo 'Successfully Registered!'; // success
        } else {
            echo 'Error Occurred!'; // failed
        }
        $stmt->close();
    } else {
        echo 'Error Occurred!';
    }

    $conn->close();
    exit(); // end create
}

// ----------------------- READ (email only) -----------------------
if ($action === 'read') {
    // Accept username OR id (prefer username if both provided)
    $byUsername = isset($_POST['username']) && $_POST['username'] !== '';
    $byId       = isset($_POST['id']) && $_POST['id'] !== '';

    // if neither field was provided, error and stop
    if (!$byUsername && !$byId) {
        $conn->close();
        exit('Empty Field(s)');
    }

    // if username exists search by username
    if ($byUsername) {
        // prepare SQL query to get email by username
        if ($stmt = $conn->prepare('SELECT email FROM users WHERE username = ?')) {
            $stmt->bind_param('s', $_POST['username']); // bind username
        } else { $conn->close(); exit('Error Occurred!'); }
    
    // else they typed an id 
    } else {
        // prepare SQL query to get email by id
        if ($stmt = $conn->prepare('SELECT email FROM users WHERE id = ?')) {
            $stmt->bind_param('i', $_POST['id']);
        } else { $conn->close(); exit('Error Occurred!'); }
    }

    $stmt->execute(); // run
    $result = $stmt->get_result(); // get results 
    if ($row = $result->fetch_assoc()) {
        header('Content-Type: application/json');
        echo json_encode(['email' => $row['email']]);
    } else {
        echo 'No Record Found!'; // no matching username or id found 
    }
    $stmt->close();
    $conn->close();
    exit(); // stop read action 
}

// ----------------------- UPDATE (email only) -----------------------
if ($action === 'update') {
    // Only allow updating email (require username + email)
    if (!isset($_POST['username'], $_POST['email'])) {
        $conn->close();
        exit('Empty Field(s)');
    }
    if ($_POST['username'] === '' || $_POST['email'] === '') {
        $conn->close();
        exit('Value Empty!');
    }

    // Ensure target user exists
    if ($stmt = $conn->prepare('SELECT id, email FROM users WHERE username = ?')) {
        $stmt->bind_param('s', $_POST['username']);
        $stmt->execute();
        $result = $stmt->get_result();
        // if no record returned user does not exist 
        if (!$row = $result->fetch_assoc()) {
            $stmt->close();
            $conn->close();
            exit('No Record Found!');
        }
        // save old email before we overwrite it
        $oldEmail = $row['email'];
        $stmt->close();
    } else {
        $conn->close();
        exit('Error Occurred!');
    }

    // Update email only
    if ($stmt = $conn->prepare('UPDATE users SET email = ?, audit_log = CONCAT(audit_log, " | Updated email from '.$oldEmail.' to '.$_POST['email'].' on '.date("Y-m-d H:i:s").'") WHERE username = ?')) {
        $stmt->bind_param('ss', $_POST['email'], $_POST['username']);
        if ($stmt->execute()) {
            echo 'Successfully Updated!';
        } else {
            echo 'Error Occurred!';
        }
        $stmt->close();
    } else {
        echo 'Error Occurred!';
    }

    $conn->close();
    exit();
}

// ----------------------- DELETE -----------------------
if ($action === 'delete') {

    // must have username typed to delete someone 
    if (!isset($_POST['username']) || $_POST['username'] === '') {
        $conn->close();
        exit('Value Empty!');
    }

    // Ensure exists
    if ($stmt = $conn->prepare('SELECT id FROM users WHERE username = ?')) {
        $stmt->bind_param('s', $_POST['username']);
        $stmt->execute();
        $stmt->store_result();

        // if the database does not find a matching username, then there is no user to delete
        if ($stmt->num_rows === 0) {
            $stmt->close();
            $conn->close();
            exit('No Record Found!');
        }
        $stmt->close();
    } else {
        $conn->close();
        exit('Error Occurred!');
    }

    // add a delete message to audit_log BEFORE removing the user
    if ($stmt = $conn->prepare('UPDATE users SET audit_log = CONCAT(audit_log, " | Deleted account on '.date("Y-m-d H:i:s").'") WHERE username = ?')) {
        $stmt->bind_param('s', $_POST['username']);
        $stmt->execute(); // update audit_log
        $stmt->close();
    }

    // actually delete the row from DB
    if ($stmt = $conn->prepare('DELETE FROM users WHERE username = ?')) {
        $stmt->bind_param('s', $_POST['username']);
        if ($stmt->execute()) {
            echo 'Successfully Deleted!';
        } else {
            echo 'Error Occurred!';
        }
        $stmt->close();
    } else {
        echo 'Error Occurred!';
    }

    $conn->close();
    exit();
}

// Fallback
$conn->close();
exit('Error Occurred!');
?>
