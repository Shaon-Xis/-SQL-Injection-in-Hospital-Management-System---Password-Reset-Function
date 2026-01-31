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
    $email=$_POST['email']; // Direct input from POST request
    
    // Vulnerability: Direct concatenation allows SQL Injection
    $query=mysqli_query($con,"select id from users where fullName='$name' and email='$email'");
    
    $row=mysqli_num_rows($query);
    if($row>0){
        // ... enters password reset logic ...
    }
}
```

**Source Code Evidence:**
<img width="2492" height="1545" alt="64bf677fe60ce462818acf86ad5e4df1" src="https://github.com/user-attachments/assets/d6f0b40c-c71e-4998-ab20-91b52ae32c7e" />


## 3. Proof of Concept (PoC)

### Authentication Bypass (Admin Account Takeover)
By injecting a tautology (`' OR '1'='1`), the query logic is altered to always return true. Since the database typically returns the first matching record, and the administrator account is usually the first record (ID: 1), this grants the attacker access to reset the administrator's password.

**Steps to Reproduce:**
1. Navigate to the password recovery page: `/hospital/hms/forgot-password.php`
2. Enter any value in the **Full Name** field.
3. Enter the payload `' OR '1'='1` in the **Email ID** field.
4. Click **Reset**.
5. The system successfully verifies the query and redirects to the **Patient Reset Password** page.
6. Enter a new password to take over the account.

**Evidence:**

**Step 1: Injecting the Payload**
The attacker enters the malicious payload into the email field.
<img width="2003" height="1133" alt="66159dda8ba3b45d38a9b380e9e14023" src="https://github.com/user-attachments/assets/15e1a91e-9992-4553-bc90-30ad41e0e547" />


**Step 2: Successful Bypass & Redirection**
The application accepts the payload and redirects to the password reset page, allowing the attacker to set a new password for the administrator.
<img width="2550" height="1524" alt="1c122002b9c0a83ed95169af3677d1ee" src="https://github.com/user-attachments/assets/88bca6a2-852d-4831-836d-27dfa6c039fe" />


## 4. Remediation
To fix this vulnerability, use **Prepared Statements** instead of direct string concatenation. This ensures that the database treats user input as data, not as executable code.

**Secure Code Example:**
```php
$stmt = $con->prepare("SELECT id FROM users WHERE fullName=? AND email=?");
$stmt->bind_param("ss", $name, $email);
$stmt->execute();
$result = $stmt->get_result();
```

## 5. Disclaimer
This report is for educational and ethical security research purposes only. The author is not responsible for any misuse of this information.
