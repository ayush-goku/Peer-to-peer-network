#include <iostream>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <vector>
#include <thread>
#include <map>
#include <mutex>
#include <algorithm>
#include <fcntl.h> // --> for file operations
#include <openssl/sha.h>
#include <sstream>

using namespace std;

#define MAX_CLIENTS 100
#define BUFFER_SIZE 1024
#define PORT 8080

// Struct for client information --> holds info about connected clients
struct ClientInfo{
    string user_id; //to identify the user
    string ip; //ip address of client
    int port; //port used by client
//     vector<string> shared_files; // for track of shared files
//     vector<string> file_hashes; // SHA1 hashes of files
};

// Struct for user credentials
struct User{
    string user_id;
    string password;
};

// Struct for group information
struct Group{
    string group_id;
    string owner_id; //user_id of the person who created the group
    vector<string> members; 
    vector<string> join_requests; //list of users who requested to join the group
    vector<string> available_files;
};

struct fileInfo{
    string user_id;
    vector<string> file_names;
    string sha1;
    vector<string> sha1_piece;      
};

// Global variables
vector<ClientInfo> clients; // List of connected clients
map<string, User> user_db;  // Registered users
map<string, Group> groups;   // group_id --> groupInfo
map<string, fileInfo> files; // user_id --> fileInfo
mutex mtx; // Mutex for protecting shared resources

// Function to handle file upload


// Function to handle each client connection
void handle_client(int client_socket) { //manages the communication with a connected client
    struct sockaddr_in client_addr; //client address
    socklen_t addr_len = sizeof(client_addr);
    getpeername(client_socket, (struct sockaddr*)&client_addr, &addr_len); //retrieves the address of the client
    char *client_ip = inet_ntoa(client_addr.sin_addr); //coverts ip address from binary to a string
    int client_port = ntohs(client_addr.sin_port); //network byte order --> host byte order
    
    cout << "Client connected: IP = " << client_ip << ", Port = " << client_port << endl;

    char buffer[BUFFER_SIZE];
    string user_id; // Store user_id for current session

    while(true){
        memset(buffer, 0, BUFFER_SIZE);
        read(client_socket, buffer, sizeof(buffer)); //reading from client socket
        string input(buffer);

        // create user
        if (input.substr(0, 11) == "create_user") {
            cout << "User creation request received.\n";
            char new_user_id[50], password[50];
            sscanf(buffer + 12, "%s %s", new_user_id, password);
            
            //mutex
            // lock_guard<mutex> lock(mtx);
            if (user_db.find(new_user_id) == user_db.end()) {
                user_db[new_user_id] = {new_user_id, password};
                send(client_socket, "User created successfully", 25, 0);
            } else{
                send(client_socket, "User already exists", 20, 0);
            }
        }

        // Login
        else if (input.substr(0, 5) == "login") {
            char login_user_id[50], password[50];
            sscanf(buffer + 6, "%s %s", login_user_id, password);
            
            // lock_guard<mutex> lock(mtx);
            //check user_id and password
            if (user_db.find(login_user_id) != user_db.end() && user_db[login_user_id].password == password) {
                user_id = login_user_id; // Store user ID for session
                ClientInfo new_client;
                new_client.user_id = user_id; //current client user_id
                new_client.ip = client_ip; //current client ip
                new_client.port = client_port; //current client port
                clients.push_back(new_client);
                send(client_socket, "Login successful", 16, 0);

                while (true) {
                    memset(buffer, 0, BUFFER_SIZE);
                    ssize_t bytes_read = read(client_socket, buffer, sizeof(buffer));
                    if (bytes_read < 0) {
                        perror("Error reading from socket");
                        break;
                    } else if (bytes_read == 0) {
                        cout << "Client disconnected." << endl;
                        break;
                    }

                    string input(buffer);
                    cout << "Received input: " << input << endl;  // Debugging line
                    
                    // Create Group
                    if (input.substr(0, 12) == "create_group") {
                        char group_id[50];
                        sscanf(buffer + 13, "%s", group_id);
                        lock_guard<mutex> lock(mtx);  // Protect shared resource
                        if (groups.find(group_id) == groups.end()) {
                            Group new_group;
                            new_group.group_id = group_id;
                            new_group.owner_id = user_id; // Set current user as owner
                            new_group.members.push_back(user_id);
                            groups[group_id] = new_group;
                            send(client_socket, "Group created successfully", 25, 0);
                        } else {
                            send(client_socket, "Group already exists", 20, 0);
                        }
                    }

                    // upload file
                    else if (input.substr(0, 11) == "upload_file") {
                        char file_name[50], group_id[50];
                        sscanf(buffer + 12, "%s %s", file_name, group_id); // Updated to read group ID
                        string t1(file_name),t2(group_id);
                        if (groups.find(group_id) != groups.end()) {
                            bool flag = false;
                            for (const auto& member : groups[group_id].members) {
                                if (member == user_id) {
                                    send(client_socket, "send sha1 codes", 15, 0);
                                    
                                    fileInfo new_file;
                                    new_file.user_id = user_id;
                                    new_file.file_names.push_back(file_name);

                                    // Fetching full sha1 code
                                    char sha1[50];
                                    memset(sha1, 0, sizeof(sha1)); // Use sizeof for safety
                                    read(client_socket, sha1, sizeof(sha1));
                                    new_file.sha1 = string(sha1);
                                    string t3(sha1);
                                    // Fetching piece-wise sha1 codes
                                    vector<string> sha1_codes;
                                    // while (true) {
                                        memset(sha1, 0, sizeof(sha1));
                                        read(client_socket, sha1, sizeof(sha1));
                                        string response(sha1);
  
                                       istringstream my_stream(response);
                                       while(my_stream)
                                       {
                                        string temp;
                                        my_stream>>temp;
                                        sha1_codes.push_back(temp);

                                    }
                                    
                                    new_file.sha1_piece = sha1_codes; // Direct assignment for clarity
                                    groups[group_id].available_files.push_back(file_name);
                                    files[user_id] = new_file;
                                    flag = true;
                                    break;
                                }
                            }

                            if (!flag) {
                                send(client_socket, "You aren't the member of this group", 35, 0);
                            }
                        } else {
                            send(client_socket, "Group doesn't exist", 20, 0);
                        }
                    }

                    else if (input.substr(0, 14) == "download_file") {
                        // Parse the group ID and file name from the command
                        char group_id[50], file_name[50];
                        sscanf(buffer + 15, "%s %s", group_id, file_name);
                        
                        lock_guard<mutex> lock(mtx);
                        // Check if the file is available in the specified group
                        if (groups.find(group_id) != groups.end()) {
                            vector<string> available_files = groups[group_id].available_files;

                            // Check if the requested file is available
                            auto it = find(available_files.begin(), available_files.end(), file_name);
                            if (it != available_files.end()) {
                                // File is available, send peer information
                                string peer_info;
                                for (const auto& client : clients) {
                                    if (files[client.user_id].file_names.size() > 0 &&
                                        find(files[client.user_id].file_names.begin(), files[client.user_id].file_names.end(), file_name) != files[client.user_id].file_names.end()) {
                                        peer_info += client.ip + ":" + to_string(client.port) + " ";
                                    }
                                }
                                peer_info.pop_back(); // Remove trailing space
                                send(client_socket, peer_info.c_str(), peer_info.size(), 0);

                                // Send the SHA1 chunk hashes for the file
                                vector<string> sha1_pieces = files[clients[0].user_id].sha1_piece; // Use first client's file data for SHA1
                                string sha1_response;
                                for (const auto& sha1 : sha1_pieces) {
                                    sha1_response += sha1 + " ";
                                }
                                sha1_response.pop_back(); // Remove trailing space
                                send(client_socket, sha1_response.c_str(), sha1_response.size(), 0);
                            } else {
                                // File not found in the group
                                send(client_socket, "File not found", 14, 0);
                            }
                        } else {
                            // Group doesn't exist
                            send(client_socket, "Group does not exist", 20, 0);
                        }
                    }

                    // Join Group
                    else if (input.substr(0, 10) == "join_group") {
                        char group_id[50];
                        sscanf(buffer + 11, "%s", group_id);
                        lock_guard<mutex> lock(mtx);
                        if (groups.find(group_id) != groups.end()) {
                            groups[group_id].join_requests.push_back(user_id);
                            send(client_socket, "Join request sent", 17, 0);
                        } else {
                            send(client_socket, "Group does not exist", 20, 0);
                        }
                    }

                    // Leave Group
                    else if (input.substr(0, 11) == "leave_group") {
                        char group_id[50];
                        sscanf(buffer + 12, "%s", group_id);
                        lock_guard<mutex> lock(mtx);
                        if (groups.find(group_id) != groups.end()) {
                            auto& members = groups[group_id].members;
                            members.erase(remove(members.begin(), members.end(), user_id), members.end());
                            vector<string> my_files;
                            my_files = files[user_id].file_names;
                            // to be done later.....
                            send(client_socket, "Left group successfully", 22, 0);
                        } else {
                            send(client_socket, "Group does not exist", 20, 0);
                        }
                    }

                    // List All Groups
                    else if (input.substr(0, 11) == "list_groups") {
                        lock_guard<mutex> lock(mtx);
                        string response = "Available groups:\n";
                        for (const auto& group : groups) {
                            response += group.second.group_id + "\n";
                        }
                        send(client_socket, response.c_str(), response.size(), 0);
                    }

                    // Accept Join Request
                    else if (input.substr(0, 14) == "accept_request") {
                        char group_id[50], requesting_user[50];
                        sscanf(buffer + 15, "%s %s", group_id, requesting_user);
                        lock_guard<mutex> lock(mtx);
                        if (groups.find(group_id) != groups.end()) {
                            if (groups[group_id].owner_id == user_id) {
                                auto& requests = groups[group_id].join_requests;
                                requests.erase(remove(requests.begin(), requests.end(), requesting_user), requests.end());
                                groups[group_id].members.push_back(requesting_user);
                                send(client_socket, "Join request accepted", 21, 0);
                            } else {
                                send(client_socket, "You aren't the owner", 20, 0);
                            }
                        } else {
                            send(client_socket, "Group does not exist", 20, 0);
                        }
                    }

                    //accept group joining request
                    else if(input.substr(0, 13) == "list_requests"){
                        char group_id[50];
                        sscanf(buffer + 14, "%s", group_id);
                        if(groups.find(group_id) != groups.end()){
                            if(groups[group_id].owner_id == user_id){
                                string response = "Available Requests:\n";
                                for(int i=0; i<groups[group_id].join_requests.size(); i++){
                                    response += groups[group_id].join_requests[i] + "\n";
                                }
                                send(client_socket, response.c_str(), response.size(), 0);
                            }
                            else{
                                send(client_socket, "You aren't the owner of this group", 34, 0);
                            }
                        }
                        else{
                            send(client_socket, "Group doesn't exist", 34, 0);
                        }
                    }

                    else if(input.substr(0, 10) == "list_files"){
                        char group_id[50];
                        sscanf(buffer + 11, " %s", group_id);
                        if(groups.find(group_id) != groups.end()){
                            bool flag = false;
                            for(int i=0; i<groups[group_id].members.size(); i++){
                                if(groups[group_id].members[i] == user_id){
                                    flag = true;
                                    string response = "";
                                    response += "Available file with the group \n";
                                    for(int j=0; j<groups[group_id].available_files.size(); j++){
                                        response += groups[group_id].available_files[j] + "\n";
                                    }
                                    send(client_socket, response.c_str(), response.size(), 0);
                                    break;
                                }
                            }
                            if(!flag) send(client_socket, "You aren't the member of this group", 35, 0);
                        }
                        else{
                            send(client_socket, "Group doesn't exist", 19, 0);
                        }
                    }

                    // Logout
                    else if (input.substr(0, 6) == "logout") {
                        send(client_socket, "Logged out", 10, 0);
                        break;
                    }

                    // Invalid Command
                    else {
                        send(client_socket, "Invalid Command", 15, 0);
                    }
                }
            }
            else { //if login fails
                send(client_socket, "Login failed", 12, 0);
            }
        }

        else if(input.substr(0, 4) == "quit"){
            send(client_socket, "Exiting...", 10, 0);;
            break;
        }

        else{
            send(client_socket, "Invalid Command", 15, 0);
        }
    }
    close(client_socket);
}

int main() {
    int server_fd, client_socket; //serverfd --> for socket creation of server
    struct sockaddr_in address; //to store address structure of server
    int opt = 1; //options for setting socket options
    socklen_t addrlen = sizeof(address); //address length

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }
    

    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY; //to listen to any interface
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) { //binds the socket to a specified address
        perror("Bind failed");
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 3) < 0) {
        perror("Listen failed");
        exit(EXIT_FAILURE);
    }

    cout << "Tracker is running on port " << PORT << "...\n";

    //accepting clients
    while (true) {
        client_socket = accept(server_fd, (struct sockaddr *)&address, &addrlen); //returns a new socket
        if (client_socket < 0) {
            perror("Client accept failed");
            exit(EXIT_FAILURE);
        }

        thread(handle_client, client_socket).detach(); //new thread is created for each client connection
        //calls the handle_client function to manage the client connection without blocking the main thread
    }
}