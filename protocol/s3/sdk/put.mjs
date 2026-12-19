import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import { readFile } from 'node:fs/promises';

const [endpoint, Bucket, Key, file] = process.argv.slice(2);
const client = new S3Client({ endpoint, forcePathStyle: true, maxAttempts: 1 });
try {
    const result = await client.send(new PutObjectCommand({ Bucket, Key, Body: await readFile(file) }));
    if (result.$metadata.httpStatusCode !== 200 || !result.ETag) throw new Error('missing PUT receipt');
} finally {
    client.destroy();
}
