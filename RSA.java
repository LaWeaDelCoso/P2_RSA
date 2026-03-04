import java.io.*;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.Scanner;

public class RSA{

    private static final SecureRandom random = new SecureRandom();

    public static void generateKeys() throws Exception{

        BigInteger p = BigInteger.probablePrime(1024, random);
        BigInteger q = BigInteger.probablePrime(1024, random);

        BigInteger n = p.multiply(q);
        BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));

        BigInteger e;
        do{
            e = new BigInteger(1024, random);
        }while(!e.gcd(phi).equals(BigInteger.ONE));

        BigInteger d = e.modInverse(phi);

        String timestamp = new SimpleDateFormat("yyyyMMddHHmmss").format(new Date());

        saveKey("public_key_" + timestamp + ".key", e, n);
        saveKey("private_key_" + timestamp + ".key", d, n);

        System.out.println("Llaves generadas correctamente.");

    }

    private static void saveKey(String filename, BigInteger exp, BigInteger n) throws Exception{
        String content = exp.toString() + "," + n.toString();
        String encoded = Base64.getEncoder().encodeToString(content.getBytes());
        Files.write(new File(filename).toPath(), encoded.getBytes());
    }

    private static BigInteger[] loadKey(String filename) throws Exception{
        byte[] encoded = Files.readAllBytes(new File(filename).toPath());
        String decoded = new String(Base64.getDecoder().decode(encoded));
        String[] parts = decoded.split(",");
        return new BigInteger[]{
                new BigInteger(parts[0]),
                new BigInteger(parts[1])
        };
    }

    public static void encryptFile(String publicKeyFile, String inputFile) throws Exception{

        BigInteger[] key = loadKey(publicKeyFile);
        BigInteger e = key[0];
        BigInteger n = key[1];

        byte[] fileBytes = Files.readAllBytes(new File(inputFile).toPath());

        BigInteger m = new BigInteger(1, fileBytes);

        if(m.compareTo(n) >= 0){
            throw new Exception("El archivo es demasiado grande para esta clave RSA.");
        }

        BigInteger c = m.modPow(e, n);

        byte[] cipherBytes = c.toByteArray();

        String extension = inputFile.substring(inputFile.lastIndexOf("."));
        String baseName = inputFile.substring(0, inputFile.lastIndexOf("."));

        Files.write(new File(baseName + "_enc" + extension).toPath(), cipherBytes);

        System.out.println("Archivo cifrado correctamente.");
    }

    public static void decryptFile(String privateKeyFile, String encryptedFile) throws Exception{

        BigInteger[] key = loadKey(privateKeyFile);
        BigInteger d = key[0];
        BigInteger n = key[1];

        byte[] cipherBytes = Files.readAllBytes(new File(encryptedFile).toPath());

        BigInteger c = new BigInteger(1, cipherBytes);

        BigInteger m = c.modPow(d, n);

        byte[] plainBytes = m.toByteArray();

        // Remover byte de signo si aparece
        if(plainBytes[0] == 0){
            byte[] tmp = new byte[plainBytes.length - 1];
            System.arraycopy(plainBytes, 1, tmp, 0, tmp.length);
            plainBytes = tmp;
        }

        String extension = encryptedFile.substring(encryptedFile.lastIndexOf("."));
        String baseName = encryptedFile.substring(0, encryptedFile.lastIndexOf("."));

        Files.write(new File(baseName + "_dec" + extension).toPath(), plainBytes);

        System.out.println("Archivo descifrado correctamente.");

    }


     public static void main(String[] args) {

        Scanner scanner = new Scanner(System.in);

        try {

            while (true) {

                System.out.println("\n===== RSA Schoolbook File Processor =====");
                System.out.println("1. Generar llaves");
                System.out.println("2. Cifrar archivo");
                System.out.println("3. Descifrar archivo");
                System.out.println("4. Salir");
                System.out.print("Seleccione una opción: ");

                String option = scanner.nextLine();

                switch (option) {

                    case "1":
                        RSA.generateKeys();
                        break;

                    case "2":
                        System.out.print("Ingrese el archivo de clave pública (.key): ");
                        String pubKey = scanner.nextLine();

                        System.out.print("Ingrese el archivo a cifrar (.txt o .bmp): ");
                        String inputFile = scanner.nextLine();

                        RSA.encryptFile(pubKey, inputFile);
                        break;

                    case "3":
                        System.out.print("Ingrese el archivo de clave privada (.key): ");
                        String privKey = scanner.nextLine();

                        System.out.print("Ingrese el archivo cifrado (_enc.txt o _enc.bmp): ");
                        String encryptedFile = scanner.nextLine();

                        RSA.decryptFile(privKey, encryptedFile);
                        break;

                    case "4":
                        System.out.println("Saliendo...");
                        scanner.close();
                        return;

                    default:
                        System.out.println("Opción inválida.");
                }
            }

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

}