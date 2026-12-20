//DEPS software.amazon.awssdk:s3:2.35.10

import java.net.URI;
import java.nio.file.Path;
import software.amazon.awssdk.auth.credentials.EnvironmentVariableCredentialsProvider;
import software.amazon.awssdk.services.s3.S3Client;

public class Put {
    public static void main(String[] args) {
        try (var client = S3Client.builder()
                .credentialsProvider(EnvironmentVariableCredentialsProvider.create())
                .endpointOverride(URI.create(args[0])).forcePathStyle(true).build()) {
            var result = client.putObject(b -> b.bucket(args[1]).key(args[2]), Path.of(args[3]));
            if (result.sdkHttpResponse().statusCode() != 200 || result.eTag() == null) {
                throw new IllegalStateException("missing PUT receipt");
            }
        }
    }
}
