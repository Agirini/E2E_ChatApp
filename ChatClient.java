import java.io.*;
import java.net.*;
import java.security.*;
import java.util.Base64;
import java.util.Scanner;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class ChatClient {
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        Socket socket = null;
        ObjectOutputStream out = null;
        ObjectInputStream in = null;

        try {
            System.out.print("Enter server host (enter for localhost): ");
            String host = sc.nextLine().trim();
            if (host.isEmpty()) host = "localhost";

            System.out.print("Enter server port (enter for 5000): ");
            String portStr = sc.nextLine().trim();
            int port = portStr.isEmpty() ? 5000 : Integer.parseInt(portStr);

            System.out.print("Enter your username: ");
            String username = sc.nextLine().trim();

            // Generate RSA keys for this client
            KeyPair keyPair = CryptoUtils.generateRSAKeys();
            PublicKey publicKey = keyPair.getPublic();
            PrivateKey privateKey = keyPair.getPrivate();

            // Connect to server
            socket = new Socket(host, port);

            // create streams (Output first to avoid deadlock)
            out = new ObjectOutputStream(socket.getOutputStream());
            in = new ObjectInputStream(socket.getInputStream());

            // Queue for GETKEY responses (single-element queue)
            BlockingQueue<Object> getKeyResponseQueue = new ArrayBlockingQueue<>(1);

            // Register with server: send username and public key
            out.writeObject(username);
            out.writeObject(publicKey);
            out.flush();

            // Reader thread: reads everything from server and handles it
            final ObjectInputStream finalIn = in;
            Thread reader = new Thread(() -> {
                try {
                    while (true) {
                        Object o = finalIn.readObject();

                        // handle null explicitly (server may send null for GETKEY)
                        if (o == null) {
                            getKeyResponseQueue.offer("USER_NOT_FOUND");
                            continue;
                        }

                        // If server replied directly with a PublicKey (response to GETKEY)
                        if (o instanceof PublicKey) {
                            getKeyResponseQueue.offer(o);
                            continue;
                        }

                        // If server sent a String, it can be either:
                        // - "USER_NOT_FOUND" (marker), OR
                        // - the sender username for a forwarded chat message.
                        if (o instanceof String) {
                            String s = (String) o;

                            if (s.equals("USER_NOT_FOUND")) {
                                // GETKEY returned null marker
                                getKeyResponseQueue.offer("USER_NOT_FOUND");
                                continue;
                            }

                            // Otherwise treat this String as the sender username (forwarded message).
                            String sender = s;
                            // Next object must be the sender's PublicKey
                            Object maybePub = finalIn.readObject();
                            if (!(maybePub instanceof PublicKey)) {
                                System.out.println("Protocol error: expected PublicKey after sender name.");
                                continue;
                            }
                            PublicKey senderPub = (PublicKey) maybePub;

                            // Now read the remaining parts of the forwarded message
                            Object encKeyObj = finalIn.readObject();
                            Object encMsgObj = finalIn.readObject();
                            Object signatureObj = finalIn.readObject();

                            if (!(encKeyObj instanceof String) || !(encMsgObj instanceof String) || !(signatureObj instanceof String)) {
                                System.out.println("Protocol error: expected encrypted strings after public key.");
                                continue;
                            }

                            String encKey = (String) encKeyObj;
                            String encMsg = (String) encMsgObj;
                            String signature = (String) signatureObj;

                            // Decrypt AES key, decrypt message, verify signature
                            try {
                                String aesKeyStr = CryptoUtils.decryptRSA(encKey, privateKey);
                                byte[] aesKeyBytes = Base64.getDecoder().decode(aesKeyStr);
                                SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");
                                String message = CryptoUtils.decryptAES(encMsg, aesKey);

                                boolean verified = CryptoUtils.verifySignature(message, signature, senderPub);
                                System.out.println("\nMessage from " + sender + ": " + message +
                                        (verified ? " ✅ Verified" : " ⚠️ Signature Invalid"));
                                System.out.print("\nYour command: ");
                            } catch (Exception ex) {
                                System.out.println("Failed to decrypt/verify incoming message.");
                                ex.printStackTrace();
                            }

                            continue; // processed forwarded message, loop again
                        }

                        // Unexpected object type
                        System.out.println("Received unexpected object of type: " + o.getClass());
                    }
                } catch (EOFException eof) {
                    System.out.println("Server closed connection.");
                } catch (Exception e) {
                    System.out.println("Reader thread exception: " + e.getMessage());
                }
            });

            reader.setDaemon(true);
            reader.start();

            // Main loop: send messages
            while (true) {
                System.out.print("\nYour command (send / exit): ");
                String cmd = sc.nextLine().trim();
                if (cmd.equalsIgnoreCase("exit")) {
                    out.writeObject("EXIT");
                    out.flush();
                    break;
                } else if (cmd.equalsIgnoreCase("send")) {
                    System.out.print("Enter receiver username: ");
                    String receiver = sc.nextLine().trim();

                    // Ask server for receiver's public key (send GETKEY)
                    out.writeObject("GETKEY:" + receiver);
                    out.flush();

                    // Wait for reader thread to put the PublicKey (or marker) into the queue
                    Object response = null;
                    try {
                        response = getKeyResponseQueue.take(); // blocks until available
                    } catch (InterruptedException ie) {
                        System.out.println("Interrupted while waiting for server response.");
                        continue;
                    }

                    if (response == null || response.equals("USER_NOT_FOUND")) {
                        System.out.println("User " + receiver + " not found / not connected.");
                        continue;
                    }

                    if (!(response instanceof PublicKey)) {
                        System.out.println("Unexpected response type for GETKEY: " + response);
                        continue;
                    }

                    PublicKey receiverPubKey = (PublicKey) response;

                    System.out.print("Enter message: ");
                    String message = sc.nextLine();

                    // Prepare hybrid encryption
                    SecretKey aesKey = CryptoUtils.generateAESKey();
                    String aesKeyStr = Base64.getEncoder().encodeToString(aesKey.getEncoded());
                    String encryptedAESKey = CryptoUtils.encryptRSA(aesKeyStr, receiverPubKey);
                    String encryptedMsg = CryptoUtils.encryptAES(message, aesKey);
                    String signature = CryptoUtils.signMessage(message, privateKey);

                    // Send using SEND command
                    out.writeObject("SEND");
                    out.writeObject(receiver);
                    out.writeObject(encryptedAESKey);
                    out.writeObject(encryptedMsg);
                    out.writeObject(signature);
                    out.flush();

                    System.out.println("Message sent to " + receiver + " (encrypted).");
                } else {
                    System.out.println("Unknown command. Use 'send' or 'exit'.");
                }
            }
        } catch (Exception e) {
            System.out.println("Client exception:");
            e.printStackTrace();
        } finally {
            // cleanup resources
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            try { if (out != null) out.close(); } catch (Exception ignored) {}
            try { if (socket != null) socket.close(); } catch (Exception ignored) {}
            sc.close();
            System.out.println("Client exited.");
        }
    }
}
