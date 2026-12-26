FROM eclipse-temurin:25-jdk AS build
WORKDIR /src
COPY . .
RUN sh ./gradlew --no-daemon --console=plain installDist

FROM eclipse-temurin:25-jre
RUN useradd --system --create-home --home-dir /home/app app \
    && install -d -o app -g app /home/app/keys
COPY --from=build /src/build/install/honeytokens-lab/lib /home/app/lib
USER app
WORKDIR /home/app
EXPOSE 8096
ENTRYPOINT ["java", "-cp", "/home/app/lib/*"]
CMD ["demo.secure.Application"]
