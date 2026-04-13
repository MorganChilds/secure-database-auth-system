## Secure Database Access & Authorization System

A web-based user management system that controls access to a MySQL database through role-based authentication.

### Technologies Used
- Java
- PHP
- HTML
- MySQL
- XAMPP
- phpMyAdmin

### Overview
This project implements a secure login and authorization system where users are assigned roles that determine what database operations they can perform. Authorization is enforced at the database level rather than the client side, improving overall system security.

### Features
- User registration with hashed password storage
- Role-based access control with three permission levels:
  - **Admin** — can Create, Read, Update, and Delete
  - **Editor** — can Read and Update only
  - **Viewer** — can Read only
- CRUD operations (Create, Read, Update, Delete) enforced at the database level
- Audit logging that tracks account creation, updates, and deletions with timestamps
- Input validation and duplicate username detection

### How to Run
1. Install XAMPP and start Apache and MySQL
2. Import the database schema into phpMyAdmin
3. Replace the database credentials in `register.php` with your own
4. Open `register.html` in your browser

### What I Learned
How to shift authorization logic from the client side to the database level, implement secure password hashing in PHP, and design a role-based access control system from scratch.
