package main

import (
	"context"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func main() {
	file, err := os.Open(os.Args[4])
	if err != nil {
		panic(err)
	}
	defer file.Close()
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(os.Args[1]), Region: os.Getenv("AWS_REGION"),
		Credentials:  credentials.NewStaticCredentialsProvider(os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN")),
		UsePathStyle: true, RetryMaxAttempts: 1,
	})
	result, err := client.PutObject(context.Background(), &s3.PutObjectInput{Bucket: aws.String(os.Args[2]), Key: aws.String(os.Args[3]), Body: file})
	if err != nil {
		panic(err)
	}
	if aws.ToString(result.ETag) == "" {
		panic("missing PUT receipt")
	}
}
