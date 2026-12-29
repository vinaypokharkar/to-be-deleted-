# Misconfigured on purpose for the IaC scan. Do not build.
FROM ubuntu:latest
ADD https://example.com/install.sh /install.sh
RUN chmod 777 /install.sh
EXPOSE 22
USER nobody
CMD ["/bin/bash"]
