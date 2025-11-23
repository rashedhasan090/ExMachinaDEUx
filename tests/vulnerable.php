<?php
// This is a vulnerable PHP file for testing the scanner.
// DO NOT DEPLOY THIS TO PRODUCTION.

$user_input = $_GET['id'];

// SQL Injection Vulnerability
$query = "SELECT * FROM users WHERE id = $user_input";
$result = mysqli_query($conn, $query);

// XSS Vulnerability
echo "Hello " . $_GET['name'];

// Command Injection Vulnerability
$cmd = $_POST['cmd'];
system($cmd);

// Remote Code Execution
$code = $_GET['code'];
eval($code);

// File Inclusion
$page = $_GET['page'];
include($page);

?>
