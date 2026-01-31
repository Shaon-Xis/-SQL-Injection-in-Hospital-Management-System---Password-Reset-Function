# PHPGurukul Hospital Management System (HMS) V4.0 - Pre-Auth SQL Injection & Admin Account Takeover

## 1. Vulnerability Overview
- **Vulnerability Type**: SQL Injection (CWE-89), Authentication Bypass (CWE-287)
- **Vendor/Software**: PHPGurukul Hospital Management System (HMS)
- **Version**: V4.0 (Latest)
- **Affected Component**: `/hospital/hms/forgot-password.php`
- **Affected Parameter**: `email` (POST method)
- **Authentication Required**: **None (Pre-Auth)**
- **Impact**: **Critical**. An unauthenticated remote attacker can bypass the password recovery verification step and forcibly reset the administrator's password, leading to a full system takeover.

## 2. Technical Analysis
The vulnerability exists in the `forgot-password.php` file. The application directly concatenates the user-supplied `email` parameter into the SQL query without using prepared statements or proper sanitization.

**Vulnerable Code Snippet (`hospital/hms/forgot-password.php`):**
```php
if(isset($_POST['submit'])){
    $name=$_POST['fullname'];
    $email=$_POST['email'];
    $query=mysqli_query($con,"select id from users where fullName='$name' and email='$email'");
    // ...
```<img width="2492" height="1545" alt="64bf677fe60ce462818acf86ad5e4df1" src="https://github.com/user-attachments/assets/491d189e-7ac9-4814-89fc-9fdccf650a31" />

## 3. Proof of Concept (PoC)

### Authentication Bypass (Admin Account Takeover)
By injecting a tautology (`' OR '1'='1`), the query logic is altered to always return true, typically fetching the first user (Administrator).

**Steps to Reproduce:**
1. Navigate to `/hospital/hms/forgot-password.php`.
2. Enter any value in **Full Name**.
3. Enter `' OR '1'='1` in **Email ID**.
4. Click **Reset**. The system redirects to the password reset page for the administrator.

**Evidence:**

**1. Injecting the Payload:**
The attacker enters the malicious payload into the email field.
<img width="2003" height="1133" alt="66159dda8ba3b45d38a9b380e9e14023" src="https://github.com/user-attachments/assets/f5a9eaca-b979-4c21-a10c-098e63e1716f" />


**2. Successful Bypass & Redirection:**
The application accepts the payload and redirects to the password reset page, allowing the attacker to set a new password.
<img width="2550" height="1524" alt="1c122002b9c0a83ed95169af3677d1ee" src="https://github.com/user-attachments/assets/e0cf400f-9d58-4063-84dc-cf96d6cef63c" />


## 4. Remediation
Use **Prepared Statements** instead of direct string concatenation to prevent SQL injection.

```php
$stmt = $con->prepare("SELECT id FROM users WHERE fullName=? AND email=?");
$stmt->bind_param("ss", $name, $email);
$stmt->execute();
```

## 5. Disclaimer
For educational and ethical security research purposes only.
