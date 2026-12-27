# Simple Password Strength Evaluator

## Project Description
This is a C language project that checks the strength of a password based on five conditions.

## Features
- Checks minimum 8 characters.
- Checks for uppercase letters.
- Checks for lowercase letters.
- Checks for digits.
- Checks for special characters.
- Displays password strength as Weak, Medium, or Strong.
- Shows missing requirements.
- Displays a summary report for multiple users.

## Technologies Used
- C Programming Language
- Structures
- Loops
- Conditional Statements
- String Handling

## How to Run

Compile:
```bash
gcc password_strength.c -o password_strength
```

Run:
```bash
./password_strength
```

## Sample Output

```text
===== PASSWORD STRENGTH EVALUATOR =====
Enter number of users (1-10): 1

Enter username: Student
Enter a sample password: Hello@123

Password Evaluation:
Score: 5/5
Strength: Strong

===== SUMMARY REPORT =====
Username             Score      Strength
Student              5/5        Strong
```

## Conclusion
This project evaluates password strength using five basic security conditions and helps users understand password requirements.
