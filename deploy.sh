#!/bin/bash

# Distributed Password Cracker Deployment Script

echo "=== Distributed Password Cracker ==="
echo "Building Docker image..."

# Build the Docker image
docker build --tag projecto_final .

if [ $? -ne 0 ]; then
    echo "Error: Failed to build Docker image"
    exit 1
fi

echo "Image built successfully!"

# Clean up old containers
echo "Cleaning up old containers..."
docker stop worker1 worker2 worker3 2>/dev/null
docker rm worker1 worker2 worker3 2>/dev/null

# Create a custom network for better communication
echo "Creating Docker network..."
docker network rm password_cracker_net 2>/dev/null
docker network create password_cracker_net

# Launch containers
echo "Launching worker containers..."

docker run -d \
    --name worker1 \
    --network password_cracker_net \
    --add-host host.docker.internal:host-gateway \
    -e TZ=$(date +%Z) \
    -v /etc/localtime:/etc/localtime:ro \
    -p 9001:9000 \
    projecto_final

docker run -d \
    --name worker2 \
    --network password_cracker_net \
    --add-host host.docker.internal:host-gateway \
    -e TZ=$(date +%Z) \
    -v /etc/localtime:/etc/localtime:ro \
    -p 9002:9000 \
    projecto_final

docker run -d \
    --name worker3 \
    --network password_cracker_net \
    --add-host host.docker.internal:host-gateway \
    -e TZ=$(date +%Z) \
    -v /etc/localtime:/etc/localtime:ro \
    -p 9003:9000 \
    projecto_final

echo "Containers launched successfully!"
echo ""
echo "To monitor the containers:"
echo "  docker logs -f worker1"
echo "  docker logs -f worker2"
echo "  docker logs -f worker3"
echo ""
echo "To check container status:"
echo "  docker ps -a"
echo ""
echo "To stop all containers:"
echo "  docker stop worker1 worker2 worker3"
echo ""
echo "To remove all containers:"
echo "  docker rm worker1 worker2 worker3"