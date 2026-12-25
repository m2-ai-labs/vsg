const { S3Client } = require('@aws-sdk/client-s3');

module.exports = new S3Client({
  region: 'us-east-2',
  credentials: {
    accessKeyId: 'AKIANOTAREALKEYQ7ZM2',
    secretAccessKey: 'NotARealAwsSecret7/Qz+NotARealAwsSecret7',
  },
});
