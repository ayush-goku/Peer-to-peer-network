# Peer-to-Peer (P2P) File Sharing Tracker

## Overview

This project implements a Peer-to-Peer (P2P) file-sharing tracker that allows users to create accounts, form groups, share files, and download files from other peers. The tracker facilitates communication between clients and maintains information about user credentials, groups, and shared files.

## Features

- **User Management**: Create new users and log in to existing accounts.
- **Group Management**: Create and manage groups, join groups, and leave groups.
- **File Sharing**: Upload files to a group and download files shared by peers.
- **SHA1 File Hashing**: Use SHA1 hashing to ensure the integrity of shared files.
- **Threading**: Handle multiple client connections simultaneously using threads.

## Prerequisites

- C++ compiler (g++, clang, etc.)
- OpenSSL library (for SHA1 hashing)
- POSIX-compatible operating system (Linux, macOS)

## Getting Started

### Compilation

1. Ensure you have the required libraries installed:
   - OpenSSL

2. Compile the `tracker.cpp` and `client.cpp` files using the following commands:

   ```bash
   g++ tracker.cpp -o tracker
   g++ client.cpp -o client -lssl -lcrypto

Running the Tracker

    Start the tracker server:

    bash

    ./tracker

    The tracker will run on port 8080 by default.

Running the Client

    Open another terminal and run the client:

    bash

    ./client

    Follow the on-screen prompts to create a user, log in, and manage groups and files.

Code Description
tracker.cpp

This file contains the implementation of the tracker server. It handles the following:

    Accepting client connections and managing communication.
    User registration and authentication.
    Group creation, joining, and management.
    File upload and download operations.
    Thread management to handle multiple clients concurrently.

client.cpp

This file implements the client-side functionality, allowing users to interact with the tracker. Key functionalities include:

    User registration and login.
    Group management: creating, joining, and leaving groups.
    File uploading and downloading.
    Listing available groups and files.

File Structure

bash

/P2P-File-Sharing-Tracker
│
├── tracker.cpp      # Tracker server implementation
├── client.cpp       # Client implementation
└── README.md        # Project documentation

Usage

    Create User: Use the create_user <user_id> <password> command to create a new user.
    Login: Use the login <user_id> <password> command to log in to an existing account.
    Create Group: Use the create_group <group_id> command to create a new group.
    Join Group: Use the join_group <group_id> to request to join a group.
    Upload File: Use the upload_file <file_name> <group_id> to upload a file to a specific group.
    Download File: Use the download_file <group_id> <file_name> to download a shared file from a group.
    Logout: Use the logout command to log out of the current session.