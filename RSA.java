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

        int blockSize = (n.bitLength()/8)-1;
        int cipherBlockSize = (n.bitLength()+7)/8;

        String extension = inputFile.substring(inputFile.lastIndexOf("."));
        String baseName = inputFile.substring(0, inputFile.lastIndexOf("."));

        FileOutputStream fos = new FileOutputStream(baseName + "_enc" + extension);

        // Guardar tamaño original del archivo (8 bytes)
        fos.write(BigInteger.valueOf(fileBytes.length).toByteArray());

        for (int i = 0; i < fileBytes.length; i += blockSize) {

            int end = Math.min(i + blockSize, fileBytes.length);
            byte[] block = new byte[end - i];
            System.arraycopy(fileBytes, i, block, 0, block.length);

            BigInteger m = new BigInteger(1, block);
            BigInteger c = m.modPow(e, n);

            byte[] cipherBlock = toFixedSize(c.toByteArray(), cipherBlockSize);
            fos.write(cipherBlock);
        }

        fos.close();

        System.out.println("Archivo cifrado correctamente.");
    }

    public static void decryptFile(String privateKeyFile, String encryptedFile) throws Exception{

        BigInteger[] key = loadKey(privateKeyFile);
        BigInteger d = key[0];
        BigInteger n = key[1];

        byte[] encryptedData = Files.readAllBytes(new File(encryptedFile).toPath());

        int cipherBlockSize = (n.bitLength() + 7) / 8;

        ByteArrayInputStream bis = new ByteArrayInputStream(encryptedData);

        // Leer tamaño original
        byte[] sizeBytes = new byte[8];
        bis.read(sizeBytes);
        int originalSize = new BigInteger(sizeBytes).intValue();

        ByteArrayOutputStream decryptedStream = new ByteArrayOutputStream();

        byte[] cipherBlock = new byte[cipherBlockSize];

        while (bis.read(cipherBlock) == cipherBlockSize) {

            BigInteger c = new BigInteger(1, cipherBlock);
            BigInteger m = c.modPow(d, n);

            byte[] plainBlock = m.toByteArray();

            if (plainBlock[0] == 0) {
                byte[] tmp = new byte[plainBlock.length - 1];
                System.arraycopy(plainBlock, 1, tmp, 0, tmp.length);
                plainBlock = tmp;
            }

            decryptedStream.write(plainBlock);
        }

        byte[] finalData = decryptedStream.toByteArray();

        // Recortar al tamaño original exacto
        byte[] trimmed = new byte[originalSize];
        System.arraycopy(finalData, 0, trimmed, 0, originalSize);

        String extension = encryptedFile.substring(encryptedFile.lastIndexOf("."));
        String baseName = encryptedFile.substring(0, encryptedFile.lastIndexOf("."));

        Files.write(new File(baseName + "_dec" + extension).toPath(), trimmed);

        System.out.println("Archivo descifrado correctamente.");

    }

    private static byte[] toFixedSize(byte[] input, int size) {
        byte[] result = new byte[size];
        int start = size - input.length;
        System.arraycopy(input, 0, result, start, input.length);
        return result;
    }

}