
from sqlalchemy import select
from main import SessionLocal, User

print("================================")
print("       THEO GROUP ADMIN SETUP")
print("================================")

email = input("Enter your registered email: ").strip().lower()

confirmation = input(
    "Type PROMOTE to make this account an administrator: "
).strip()

if confirmation != "PROMOTE":
    print("Operation cancelled.")
    raise SystemExit

with SessionLocal() as db:
    user = db.scalar(
        select(User).where(User.email == email)
    )

    if not user:
        print("Account not found.")
        print("Register the account first.")
        raise SystemExit

    if not user.is_active:
        print("This account is inactive.")
        raise SystemExit

    user.role = "admin"
    db.commit()
    db.refresh(user)

    print("\nAdministrator account updated!")
    print("Name:", user.full_name)
    print("Email:", user.email)
    print("Role:", user.role)

print("\nYou can now sign in using the normal login page.")
