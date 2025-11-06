import java.io.*;
import java.net.*;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;

public class ChatServer {
    // stores username -> {ObjectOutputStream, PublicKey}
    public static Map<String, Object[]> clients = new HashMap<>();

    public static void main(String[] args) {
        int port = 5000;
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            System.out.println("🔒 Secure Chat Server started on port " + port + "...");
            while (true) {
                Socket socket = serverSocket.accept();
                new Thread(new ClientHandler(socket)).start();
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    static class ClientHandler implements Runnable {
        Socket socket;
        String username;
        ObjectOutputStream out;
        ObjectInputStream in;

        ClientHandler(Socket socket) {
            this.socket = socket;
        }

        public void run() {
            try {
                // Create output first, then input to avoid stream deadlock
                out = new ObjectOutputStream(socket.getOutputStream());
                in = new ObjectInputStream(socket.getInputStream());

                // Read registration: username (String) then PublicKey (object)
                username = (String) in.readObject();
                PublicKey pubKey = (PublicKey) in.readObject();

                clients.put(username, new Object[]{out, pubKey});
                System.out.println(username + " connected.");

                // main loop - protocol based
                while (true) {
                    Object obj = in.readObject();
                    if (obj instanceof String) {
                        String cmd = (String) obj;
                        if (cmd.startsWith("GETKEY:")) {
                            String requested = cmd.substring("GETKEY:".length());
                            Object[] data = clients.get(requested);
                            if (data != null) {
                                PublicKey requestedKey = (PublicKey) data[1];
                                out.writeObject(requestedKey);
                            } else {
                                out.writeObject(null);
                            }
                            out.flush();
                        } else if (cmd.equals("SEND")) {
                            // Next objects: receiver, encryptedAESKey, encryptedMsg, signature
                            String receiver = (String) in.readObject();
                            String encryptedAESKey = (String) in.readObject();
                            String encryptedMsg = (String) in.readObject();
                            String signature = (String) in.readObject();

                            Object[] receiverData = clients.get(receiver);
                            if (receiverData != null) {
                                ObjectOutputStream receiverOut = (ObjectOutputStream) receiverData[0];
                                PublicKey senderPubKey = (PublicKey) clients.get(username)[1];

                                // Forward: senderUsername, senderPublicKey, encryptedAESKey, encryptedMsg, signature
                                receiverOut.writeObject(username);
                                receiverOut.writeObject(senderPubKey);
                                receiverOut.writeObject(encryptedAESKey);
                                receiverOut.writeObject(encryptedMsg);
                                receiverOut.writeObject(signature);
                                receiverOut.flush();
                            } else {
                                // Optionally, inform sender that receiver not connected
                                out.writeObject("USER_NOT_FOUND");
                                out.flush();
                            }
                        } else if (cmd.equals("EXIT")) {
                            break;
                        } else {
                            // unknown command - ignore or handle
                        }
                    } else {
                        // unexpected object type
                    }
                }
            } catch (Exception e) {
                System.out.println((username == null ? "A client" : username) + " disconnected.");
            } finally {
                try {
                    clients.remove(username);
                    if (socket != null) socket.close();
                } catch (IOException ignored) {}
            }
        }
    }
}
