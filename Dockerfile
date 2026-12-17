FROM alpine:3.22

RUN apk add --no-cache \
    build-base \
    cmake \
    spdlog-dev \
    python3 \
    git

WORKDIR /app

RUN git clone https://github.com/p-ranav/argparse && \
    git -C argparse checkout -q 9550b0a88c85120a0bf456af935eed2956c73340 && \
    cd argparse && mkdir build && cd build && cmake .. && make install

COPY . .

RUN mkdir build && cd build && \
    cmake .. && \
    make

EXPOSE 5000/udp
EXPOSE 9997/tcp

RUN adduser -D -H -u 10001 srtla
USER srtla

ENTRYPOINT ["./build/srtla_rec"]
