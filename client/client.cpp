#include <iostream>
#include <cstring>
#include <unistd.h>
#include <stdio.h>
#include <thread>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <vector>
#include <random>
#include <openssl/evp.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <iomanip>
#include <sstream>

using namespace std;

#define BUFFER_SIZE 1024
#define CHUNK_SIZE 512 * 1024 //512 KB

// Function to calculate SHA1 code for a file
string calculate_full_sha1(const string& filePath) {
    unsigned char hash[EVP_MAX_MD_SIZE]; // Buffer for the hash
    unsigned int hashLen;
    
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new(); // Create a new context for hashing
    if (!mdctx) {
        cerr << "Error: Failed to create EVP_MD_CTX." << endl;
        return ""; // return an empty string on error
    }

    if (EVP_DigestInit_ex(mdctx, EVP_sha1(), nullptr) != 1) { // Initialize SHA1
        cerr << "Error: Failed to initialize SHA1 digest." << endl;
        EVP_MD_CTX_free(mdctx);
        return ""; // return an empty string on error
    }

    int fileDescriptor = open(filePath.c_str(), O_RDONLY);
    if (fileDescriptor < 0) {
        cerr << "Error: Could not open file " << filePath << endl;
        EVP_MD_CTX_free(mdctx); // Free the context
        return ""; // return an empty string on error
    }

    const size_t chunkSize = 512 * 1024; // 512 KB
    char* buffer = new char[chunkSize];
    ssize_t bytesRead;

    // Read the file and update the digest
    while ((bytesRead = read(fileDescriptor, buffer, chunkSize)) > 0) {
        if (EVP_DigestUpdate(mdctx, buffer, bytesRead) != 1) { // Update the digest with the read chunk
            cerr << "Error: Failed to update SHA1 digest." << endl;
            delete[] buffer; // Clean up buffer
            close(fileDescriptor);
            EVP_MD_CTX_free(mdctx); // Free the context
            return ""; // return an empty string on error
        }
    }

    if (bytesRead < 0) {
        cerr << "Error: Failed to read file " << filePath << endl;
    }

    // Finalize the digest
    if (EVP_DigestFinal_ex(mdctx, hash, &hashLen) != 1) {
        cerr << "Error: Failed to finalize SHA1 digest." << endl;
        delete[] buffer; // Clean up buffer
        close(fileDescriptor);
        EVP_MD_CTX_free(mdctx); // Free the context
        return ""; // return an empty string on error
    }

    // Convert the hash to a hex string
    stringstream ss;
    for (unsigned int i = 0; i < hashLen; ++i) {
        ss << hex << setw(2) << setfill('0') << static_cast<int>(hash[i]);
    }

    delete[] buffer; // Clean up buffer
    close(fileDescriptor);
    EVP_MD_CTX_free(mdctx); // Free the context

    return ss.str(); // Return the full SHA-1 hash as a string
}

// Function to calculate sha1 code for chunks
vector<string> calculate_sha1_chunks(const string& filePath) {
    vector<string> hashes;
    unsigned char hash[EVP_MAX_MD_SIZE]; // Buffer for the hash
    unsigned int hashLen;

    int fileDescriptor = open(filePath.c_str(), O_RDONLY);
    if (fileDescriptor < 0) {
        cerr << "Error: Could not open file " << filePath << endl;
        return hashes; // Return empty vector
    }

    const size_t chunkSize = 512 * 1024; // 512 KB
    char* buffer = new char[chunkSize];
    ssize_t bytesRead;

    while ((bytesRead = read(fileDescriptor, buffer, chunkSize)) > 0) {
        EVP_MD_CTX* mdctx = EVP_MD_CTX_new(); // Create a new context for hashing
        if (!mdctx) {
            cerr << "Error: Failed to create EVP_MD_CTX." << endl;
            delete[] buffer;
            close(fileDescriptor);
            return hashes; // Return empty vector
        }

        if (EVP_DigestInit_ex(mdctx, EVP_sha1(), nullptr) != 1) { // Initialize SHA1
            cerr << "Error: Failed to initialize SHA1 digest." << endl;
            EVP_MD_CTX_free(mdctx);
            delete[] buffer;
            close(fileDescriptor);
            return hashes; // Return empty vector
        }

        // Update the digest with the chunk
        if (EVP_DigestUpdate(mdctx, buffer, bytesRead) != 1) {
            cerr << "Error: Failed to update SHA1 digest." << endl;
            EVP_MD_CTX_free(mdctx);
            delete[] buffer;
            close(fileDescriptor);
            return hashes; // Return empty vector
        }

        // Finalize the digest
        if (EVP_DigestFinal_ex(mdctx, hash, &hashLen) != 1) {
            cerr << "Error: Failed to finalize SHA1 digest." << endl;
            EVP_MD_CTX_free(mdctx);
            delete[] buffer;
            close(fileDescriptor);
            return hashes; // Return empty vector
        }

        // Convert the hash to a hex string
        stringstream ss;
        for (unsigned int i = 0; i < hashLen; ++i) {
            ss << hex << setw(2) << setfill('0') << static_cast<int>(hash[i]);
        }

        hashes.push_back(ss.str()); // Store the hash in the vector
        EVP_MD_CTX_free(mdctx); // Free the context
    }

    if (bytesRead < 0) {
        cerr << "Error: Failed to read file " << filePath << endl;
    }

    delete[] buffer; // Clean up buffer
    close(fileDescriptor);

    return hashes; // Return vector of SHA-1 hashes
}

// Function to upload a file

// Function to send a command to the tracker
void send_command(int sockfd, const string& command) {
    if (send(sockfd, command.c_str(), command.size(), 0) == -1) {
        perror("Error sending command");
    }
}

// Function to find an available port
int find_available_port(int start_port, int end_port) {
    for (int port = start_port; port <= end_port; ++port) {
        int sockfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sockfd < 0) {
            continue; // Failed to create socket, skip to next
        }

        sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = INADDR_ANY;

        // Try to bind the socket
        if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            close(sockfd); // Successfully bound, close the socket
            return port; // Return the available port
        }

        close(sockfd); // Binding failed, close the socket
    }
    return -1; // No available port found
}

// Function to receive a response from the tracker
string receive_response(int sockfd) {
    char buffer[BUFFER_SIZE];
    ssize_t bytes_received = recv(sockfd, buffer, sizeof(buffer) - 1, 0);
    if (bytes_received < 0) {
        perror("Error receiving response");
        return "";
    } else if (bytes_received == 0) {
        cout << "Server closed the connection." << endl;
        return ""; // Connection closed
    }
    buffer[bytes_received] = '\0';
    return string(buffer);
}

//Function to handle incoming connections
void listen_to_peers(int listen_port){
    int listen_sockfd;
    struct sockaddr_in listen_addr;

    listen_sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if(listen_sockfd < 0){
        perror("Socket creation failed");
        return;
    }     

    listen_addr.sin_family = AF_INET;
    listen_addr.sin_port = htons(listen_port);
    listen_addr.sin_addr.s_addr = INADDR_ANY;

    if(bind(listen_sockfd, (struct sockaddr *)&listen_addr, sizeof(listen_addr)) < 0){
        perror("Bind failed");
        return;
    }

    if(listen(listen_sockfd, 5) < 0){
        perror("Listen failed");
        return;
    }

    cout << "Listening for peers on port " << listen_port << "...\n";

    while(true){
        struct sockaddr_in peer_addr;
        socklen_t addr_len = sizeof(peer_addr);
        int peer_socket = accept(listen_sockfd, (struct sockaddr *)&peer_addr, &addr_len);
        if(peer_socket < 0){
            perror("Peer accept failed");
            continue;
        }

        //Handling the peer connection in a new thread
        thread([peer_socket](){
            char buffer[BUFFER_SIZE];
            while(true){
                memset(buffer, 0, sizeof(buffer));
                ssize_t bytes_received = read(peer_socket, buffer, sizeof(buffer));
                if(bytes_received <= 0){ // if empty msg received
                    cout << "Peer disconnected" << "\n";
                    break;
                }
                cout << "Receibed from peer" << buffer << "\n";
            }
            close(peer_socket);
        }).detach();
    }
    close(listen_sockfd);
}

int main() {
    int sockfd;
    struct sockaddr_in server_addr;

    // Finding an available port for the client
    int listen_port = find_available_port(8081, 8090);
    if(listen_port == -1){
        cerr << "No available ports found" << "\n";
        return -1;
    }

    //creating thread to listen for peers on the selected port
    thread(listen_to_peers, listen_port).detach();

    sockfd = socket(AF_INET, SOCK_STREAM, 0); // Create socket
    if (sockfd < 0) {
        perror("Socket creation failed");
        return -1;
    }

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(8080);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    // Connect to the server
    if (connect(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Connection failed");
        return -1;
    }

    string command;
    while (true) {
        cout << "Enter command: ";
        cout.flush(); // Ensure the prompt is immediately shown without delay

        getline(cin, command); // Get command input from user
        
        if (command == "exit") {
            send_command(sockfd, command); // Send exit command to server
            break; // Exit loop and close connection
        }

        if (command.substr(0, 11) == "upload_file") {
            send_command(sockfd, command);
            string response = receive_response(sockfd);
            if (response == "send sha1 codes") {
                char file_name[50];
                char group_id[50];  // Added to accommodate the group ID
                sscanf(command.c_str() + 12, "%s %s", file_name, group_id); // Updated to read group ID
                
                string full_sha1 = calculate_full_sha1(file_name);
                send_command(sockfd, full_sha1);
                
                vector<string> sha1_chunks = calculate_sha1_chunks(file_name);
                string send;
                for (const auto& sha1 : sha1_chunks) {
                    send+=sha1 +" ";
                }
                send.pop_back();
                send_command(sockfd, send.c_str());
            }
        }
        else{
            send_command(sockfd, command); // Send the command to the server
            string response = receive_response(sockfd); // Receive response from the server

            if (response.empty()) {
            cout << "No response or connection lost. Exiting..." << endl;
            break;
            }
            cout << "Response: " << response << endl; // Display the server response
        }
    }

    close(sockfd); // Close the socket connection
    return 0;
}