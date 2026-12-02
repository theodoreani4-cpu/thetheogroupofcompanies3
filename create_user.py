
from getpass import getpass

from main import SessionLocal, User, hash_password


def main():
    db = SessionLocal()

    try:
        print("\nTHEO GROUP — CREATE CUSTOMER ACCOUNT\n")

        full_name = input("Full name: ").strip()
        email = input("Email address: ").strip().lower()

        password = getpass("Create password: ")
        confirm = getpass("Confirm password: ")

        if len(full_name) < 2:
            raise ValueError("Enter a valid full name.")

        if len(password) < 10:
            raise ValueError(
                "Password must contain at least 10 characters."
            )

        if password != confirm:
            raise ValueError("Passwords do not match.")

        existing = (
            db.query(User)
            .filter(User.email == email)
            .first()
        )

        if existing:
            raise ValueError(
                "An account with this email already exists."
            )

        user = User(
            full_name=full_name,
            email=email,
            password_hash=hash_password(password),
            role="customer"
        )

        db.add(user)
        db.commit()

        print("\nCustomer account created successfully.")

    except Exception as error:
        db.rollback()
        print(f"\nCould not create account: {error}")

    finally:
        db.close()


if __name__ == "__main__":
    main()
