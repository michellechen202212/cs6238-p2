import sys
from passlib.hash import sha512_crypt

SHADOW_FILE = "./app/shadow"
PASSWD_FILE = "./app/passwd"


class User:

    @staticmethod
    def user_exists(username):
        with open(SHADOW_FILE, "r") as fp:
            for line in fp:
                if line.startswith(username + ":"):
                    return True
        return False

    @staticmethod
    def get_shadow_entry(username):
        with open(SHADOW_FILE, "r") as fp:
            for line in fp:
                if line.startswith(username + ":"):
                    return line.strip()
        return None

    @staticmethod
    def hash_password(password, salt):
        return sha512_crypt.hash(
            password,
            salt_size=8,
            salt=salt,
            rounds=5000
        )

    @staticmethod
    def verify_password(username, hardened_password):

        entry = User.get_shadow_entry(username)

        if entry is None:
            return False

        fields = entry.split(":")
        stored_hash = fields[1]

        parts = stored_hash.split("$")
        salt = parts[2]

        calculated_hash = sha512_crypt.hash(
            hardened_password,
            salt_size=8,
            salt=salt,
            rounds=5000
        )

        return calculated_hash == stored_hash

    @staticmethod
    def update_shadow_hash(username, new_hash):

        lines = []

        with open(SHADOW_FILE, "r") as fp:
            for line in fp:

                fields = line.strip().split(":")

                if fields[0] == username:
                    fields[1] = new_hash
                    line = ":".join(fields)

                lines.append(line)

        with open(SHADOW_FILE, "w") as fp:
            for line in lines:
                fp.write(line + "\n")

    @staticmethod
    def create_user(username, password, salt, initial_token):

        hardened_password = password + initial_token

        hashed_password = User.hash_password(
            hardened_password,
            salt
        )

        # passwd entry
        uid = 1000

        with open(PASSWD_FILE, "r") as fp:
            for line in fp:
                parts = line.split(":")
                try:
                    uid = max(uid, int(parts[2]) + 1)
                except:
                    pass

        passwd_line = (
            f"{username}:x:{uid}:{uid}:,,,:"
            f"/home/{username}:/bin/bash"
        )

        shadow_line = (
            f"{username}:{hashed_password}:17710:0:99999:7:::"
        )

        with open(PASSWD_FILE, "a") as fp:
            fp.write(passwd_line + "\n")

        with open(SHADOW_FILE, "a") as fp:
            fp.write(shadow_line + "\n")

    @staticmethod
    def delete_user(username):

        passwd_lines = []
        shadow_lines = []

        with open(PASSWD_FILE, "r") as fp:
            for line in fp:
                if not line.startswith(username + ":"):
                    passwd_lines.append(line)

        with open(SHADOW_FILE, "r") as fp:
            for line in fp:
                if not line.startswith(username + ":"):
                    shadow_lines.append(line)

        with open(PASSWD_FILE, "w") as fp:
            fp.writelines(passwd_lines)

        with open(SHADOW_FILE, "w") as fp:
            fp.writelines(shadow_lines)


def create_user_action():

    username = input("Username: ")
    password = input("Password: ")
    confirm_password = input("Confirm Password: ")
    salt = input("Salt: ")
    initial_token = input("Initial Token: ")

    if User.user_exists(username):
        print(f"FAILURE: user {username} already exists")
        return

    if password != confirm_password:
        print("FAILURE: passwords do not match")
        return

    User.create_user(
        username,
        password,
        salt,
        initial_token
    )

    print(f"SUCCESS: {username} created")


def login_action():

    username = input("Username: ")
    password = input("Password: ")
    current_token = input("Current Token: ")
    next_token = input("Next Token: ")

    if not User.user_exists(username):
        print(f"FAILURE: user {username} does not exist")
        return

    hardened_password = password + current_token

    if not User.verify_password(
        username,
        hardened_password
    ):
        print("FAILURE: either passwd or token incorrect")
        return

    entry = User.get_shadow_entry(username)

    stored_hash = entry.split(":")[1]
    salt = stored_hash.split("$")[2]

    new_hash = User.hash_password(
        password + next_token,
        salt
    )

    User.update_shadow_hash(
        username,
        new_hash
    )

    print("SUCCESS: Login Successful")


def update_password_action():

    username = input("Username: ")
    password = input("Password: ")
    new_password = input("New Password: ")
    confirm_password = input("Confirm New Password: ")
    new_salt = input("New Salt: ")
    current_token = input("Current Token: ")
    next_token = input("Next Token: ")

    if not User.user_exists(username):
        print(f"FAILURE: user {username} does not exist")
        return

    if new_password != confirm_password:
        print("FAILURE: passwords do not match")
        return

    if not User.verify_password(
        username,
        password + current_token
    ):
        print("FAILURE: either passwd or token incorrect")
        return

    new_hash = User.hash_password(
        new_password + next_token,
        new_salt
    )

    User.update_shadow_hash(
        username,
        new_hash
    )

    print(f"SUCCESS: user {username} updated")


def delete_user_action():

    username = input("Username: ")
    password = input("Password: ")
    current_token = input("Current Token: ")

    if not User.user_exists(username):
        print(f"FAILURE: user {username} does not exist")
        return

    if not User.verify_password(
        username,
        password + current_token
    ):
        print("FAILURE: either passwd or token incorrect")
        return

    User.delete_user(username)

    print(f"SUCCESS: user {username} Deleted")


def main():

    while True:

        print("Select an action:")
        print("1) Create a user")
        print("2) Login")
        print("3) Update password")
        print("4) Delete user account")

        choice = input()

        if choice == "1":
            create_user_action()

        elif choice == "2":
            login_action()

        elif choice == "3":
            update_password_action()

        elif choice == "4":
            delete_user_action()

        else:
            print("Invalid option")


if __name__ == "__main__":
    main()
