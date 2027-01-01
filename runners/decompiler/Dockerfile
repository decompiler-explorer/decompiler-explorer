FROM --platform=linux/amd64 python:3.13-slim-bookworm AS base

RUN useradd -ms /bin/false decompiler_user
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user

RUN pip install --user 'requests>=2.27,<3.0'

FROM --platform=linux/amd64 python:3.13-slim-trixie AS base-trixie

RUN useradd -ms /bin/false decompiler_user
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user

RUN pip install --user 'requests>=2.27,<3.0'


# Binary Ninja
FROM base-trixie AS binja
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends libdbus-1-3 \
    && rm -rf /var/lib/apt/lists/*
USER decompiler_user

RUN mkdir ~/.binaryninja
COPY tools/binja/license.dat /home/decompiler_user/.binaryninja/license.dat
COPY tools/binja/binaryninja-6.0.10601 /home/decompiler_user/binaryninja/
COPY decompile_bn.py .
ENV PYTHONPATH=/home/decompiler_user/binaryninja/python/:$PYTHONPATH

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_bn.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_bn.py" ]


# angr
FROM base AS angr
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
RUN pip install --user 'angr~=10.0.10'
COPY decompile_angr.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_angr.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_angr.py" ]


# Ghidra
FROM base AS ghidra
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip wget libfreetype6 \
    && rm -rf /var/lib/apt/lists/*

RUN wget https://aka.ms/download-jdk/microsoft-jdk-21.0.4-linux-$(uname -m | sed 's/x86_64/x64/').tar.gz \
    && tar xf microsoft-jdk-21.0.4-linux-$(uname -m | sed 's/x86_64/x64/').tar.gz \
    && rm microsoft-jdk-21.0.4-linux-$(uname -m | sed 's/x86_64/x64/').tar.gz \
    && mv jdk-21.0.4+7 jdk

USER decompiler_user

RUN wget https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.2_build/ghidra_12.1.2_PUBLIC_20260605.zip -O ghidra.zip \
    && unzip ghidra.zip \
    && rm ghidra.zip \
    && mv ghidra_* ghidra

RUN mkdir ghidra_scripts
COPY tools/ghidra/DecompilerExplorer.java ./ghidra_scripts
COPY decompile_ghidra.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_ghidra.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_ghidra.py" ]

# Snowman
FROM base AS snowman
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake git libboost-dev qtbase5-dev qt5-qmake qtbase5-dev-tools \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user
RUN git clone https://github.com/mborgerson/snowman.git \
    && cmake -B snowman/build -DNC_QT5=YES -DCMAKE_INSTALL_PREFIX=install snowman/src/ \
    && cmake --build snowman/build -j$(nproc) \
    && cmake --install snowman/build \
    && rm -rf snowman

COPY decompile_snowman.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_snowman.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_snowman.py" ]

# RetDec
FROM base AS retdec
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends wget xz-utils \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user
RUN wget https://github.com/avast/retdec/releases/download/v5.0/RetDec-v5.0-Linux-Release.tar.xz \
    && mkdir retdec \
    && cd retdec \
    && tar xf ../RetDec-v5.0-Linux-Release.tar.xz \
    && cd .. \
    && rm RetDec-v5.0-Linux-Release.tar.xz
COPY decompile_retdec.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_retdec.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_retdec.py" ]

# RecStudio
FROM base AS recstudio
USER root
RUN dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install -y --no-install-recommends wget libc6:i386 libstdc++6:i386 \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user
RUN wget http://www.backerstreet.com/rec/RecStudioLinux.tgz \
    && tar xf 'RecStudioLinux.tgz' \
    && rm 'RecStudioLinux.tgz' \
    && mkdir output
WORKDIR /home/decompiler_user
COPY decompile_recstudio.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_recstudio.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_recstudio.py" ]

# Reko
FROM base AS reko
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends git build-essential cmake wget gcc g++ libcapstone-dev pkg-config p7zip-full unzip \
    && wget https://packages.microsoft.com/config/debian/12/packages-microsoft-prod.deb -O packages-microsoft-prod.deb \
    && dpkg -i packages-microsoft-prod.deb \
    && rm packages-microsoft-prod.deb \
    && apt-get update \
    && apt-get install -y apt-transport-https \
    && apt-get update \
    && apt-get install -y dotnet-runtime-8.0 dotnet-sdk-9.0 \
    && rm -rf /var/lib/apt/lists/*
# Need .NET 9.0 SDK to build and .NET 8.0 Runtime to run

USER decompiler_user
WORKDIR /home/decompiler_user
# Need to build only the CmdLine and Runtime targets from the solution
# but there are no dedicated targets in BuildTargets.csproj
RUN git clone --depth=1 --branch=version-0.12.4 https://github.com/uxmal/reko.git \
    && cd reko \
    && printf '%s\n' \
            '{' \
            '  "solution": {' \
            '    "path": "Reko-decompiler.slnx",' \
            '    "projects": [' \
            '      "Drivers\\CmdLine\\CmdLine.csproj",' \
            '      "Installers\\Runtime\\Runtime.csproj"' \
            '    ]' \
            '  }' \
            '}' \
            > src/Reko-CmdLine.slnf \
    && dotnet build ./src/tools/c2xml/c2xml.csproj -c Release -v:m -m:1 \
    && dotnet build ./src/Reko-CmdLine.slnf -c UnixRelease -p:Platform=x64 -v:m -m \
    && dotnet msbuild -p:Platform=x64 -p:Configuration=Release -t:create_runtime_nupkg -m ./src/BuildTargets/BuildTargets.csproj \
    && dotnet msbuild -p:Platform=x64 -p:Configuration=Release -t:create_release -m ./src/BuildTargets/BuildTargets.csproj \
    && cp bin/CmdLine*.zip ../CmdLine.zip \
    && cd .. \
    && rm -rf reko .nuget

RUN mkdir reko \
    && cd reko \
    && unzip ../CmdLine.zip

WORKDIR /home/decompiler_user
COPY decompile_reko.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_reko.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_reko.py" ]

# Boomerang
FROM base AS boomerang
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends wget bzip2 libexpat1 qtbase5-dev libcapstone-dev \
    && rm -rf /var/lib/apt/lists/*

RUN wget https://github.com/BoomerangDecompiler/boomerang/releases/download/v0.5.2/boomerang-v0.5.2-linux64.tar.gz -O boomerang.tar.gz \
    && tar xf boomerang.tar.gz \
    && rm boomerang.tar.gz \
    && cp -r boomerang*/* /usr \
    && ln -s /usr/lib/boomerang/libboomerang.so /usr/lib

USER decompiler_user
WORKDIR /home/decompiler_user
COPY decompile_boomerang.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_boomerang.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_boomerang.py" ]

# Hex-Rays
FROM base AS hexrays

COPY tools/hexrays/.idapro-9.4 /home/decompiler_user/.idapro/
COPY tools/hexrays/ida-9.4 /home/decompiler_user/ida/
COPY tools/hexrays/efd64 /home/decompiler_user/ida
COPY tools/hexrays/batch.py /home/decompiler_user/ida
COPY tools/hexrays/version.py /home/decompiler_user/ida

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends libsecret-1-0 \
    && rm -rf /var/lib/apt/lists/*

RUN chmod +x /home/decompiler_user/ida/efd64 \
    && chown -R decompiler_user /home/decompiler_user/ida \
    && chown -R decompiler_user /home/decompiler_user/.idapro

USER decompiler_user
WORKDIR /home/decompiler_user

RUN /home/decompiler_user/ida/idapyswitch --force-path /usr/local/lib/libpython3.13.so

COPY decompile_hexrays.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_hexrays.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_hexrays.py" ]

# Dewolf
FROM base-trixie AS dewolf
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends libdbus-1-3 \
    && apt-get install -y --no-install-recommends astyle libgraph-easy-perl git \
    && pip install pipenv \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user

RUN mkdir ~/.binaryninja
COPY tools/dewolf/license.dat /home/decompiler_user/.binaryninja/license.dat
COPY tools/binja/binaryninja-6.0.10601 /home/decompiler_user/binaryninja/

RUN git clone --depth=1 --branch=v2026-04-01 https://github.com/fkie-cad/dewolf.git \
    && cd dewolf \
    && pipenv install -r ./requirements.txt \
    && pipenv install "setuptools<82" \
    && pipenv run python /home/decompiler_user/binaryninja/scripts/install_api.py

ENV PYTHONPATH=/home/decompiler_user/binaryninja/python/:$PYTHONPATH
COPY decompile_dewolf.py .
COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_dewolf.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_dewolf.py" ]

# Relyze
FROM base AS relyze
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends wget
RUN mkdir -pm755 /etc/apt/keyrings \
    && wget -nc --no-check-certificate -O /etc/apt/keyrings/winehq-archive.key https://dl.winehq.org/wine-builds/winehq.key \
    && wget -nc --no-check-certificate -P /etc/apt/sources.list.d/ https://dl.winehq.org/wine-builds/debian/dists/bullseye/winehq-bullseye.sources
RUN dpkg --add-architecture i386 \
    && apt-get update \
    && apt-get install -y --no-install-recommends winehq-stable \
    && rm -rf /var/lib/apt/lists/*
RUN wget -nc -O /innoextract_amd64.deb https://download.opensuse.org/repositories/home:/dscharrer/Debian_11/amd64/innoextract_1.9-0.1_amd64.deb \
    && apt-get update \
    && apt-get install -y --no-install-recommends /innoextract_amd64.deb \
    && rm /innoextract_amd64.deb \
    && rm -rf /var/lib/apt/lists/*

USER decompiler_user
WORKDIR /home/decompiler_user

RUN wget -O ./update_win64.xml https://www.relyze.com/update?family=RLZ\&plat=win\&arch=x64 \
    && wget -O ./Relyze_Desktop_x_x_x_win64.exe https://www.relyze.com/$(grep -oP "(?<=<Installer>)(\S+)(?=</Installer>)" update_win64.xml) \
    && rm ./update_win64.xml
RUN innoextract  -d ./RelyzeDesktop ./Relyze_Desktop_x_x_x_win64.exe \
    && rm ./Relyze_Desktop_x_x_x_win64.exe
ENV WINEPREFIX=/home/decompiler_user/.wine-relyze
RUN winecfg 2>/dev/null && wineserver --kill
ENV WINEDLLOVERRIDES="dbghelp=n;symsrv=n"
RUN rm -rf $WINEPREFIX/drive_c/users/decompiler_user/Documents
RUN mkdir $WINEPREFIX/drive_c/users/decompiler_user/Documents
RUN ln -s /home/decompiler_user/RelyzeDesktop/commonappdata/Relyze64 $WINEPREFIX/drive_c/ProgramData/Relyze64
RUN mkdir -p $WINEPREFIX/drive_c/users/decompiler_user/AppData/Roaming/Relyze

COPY tools/relyze/License.txt $WINEPREFIX/drive_c/users/decompiler_user/AppData/Roaming/Relyze
COPY tools/relyze/decompiler_explorer.rb .
COPY decompile_relyze.py .
COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_relyze.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_relyze.py" ]

# rev.ng
FROM base AS revng
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Install rev.ng
ADD "https://api.github.com/repos/revng/revng/commits?per_page=1" latest_commit
RUN cd / && curl -L -s 'https://rev.ng/downloads/revng-distributable/master/install.sh' | bash

USER decompiler_user
WORKDIR /home/decompiler_user
COPY decompile_revng.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_revng.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_revng.py" ]

# Kuna
FROM base AS kuna
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl git build-essential \
    && rm -rf /var/lib/apt/lists/* \
    && curl https://sh.rustup.rs -sSf | sh -s -- --default-toolchain stable -y

# Install Kuna
RUN cd / \
    && . "$HOME/.cargo/env" \
    && git clone https://github.com/Noelo-Lab/kuna kuna-build \
    && cd /kuna-build \
    && make \
    && mkdir /kuna \
    && cp decompiler/target/release/kuna /kuna \
    && cp -R specs /kuna \
    && cd / \
    && rm -rf /kuna-build

USER decompiler_user
WORKDIR /home/decompiler_user
COPY decompile_kuna.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_kuna.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_kuna.py" ]


# Fission
FROM base AS fission
USER root
ARG FISSION_VERSION=v0.7.0
ARG FISSION_SHA256=c348f9a5bb3a94746ec1ff30509d38ac36ef6be59c8b8008d9d55640be8e63a2
RUN curl -fsSL -o /tmp/fission.tar.gz \
        https://github.com/fission-systems/Fission/releases/download/${FISSION_VERSION}/fission-x86_64-unknown-linux-gnu.tar.gz \
    && echo "${FISSION_SHA256}  /tmp/fission.tar.gz" | sha256sum -c - \
    && mkdir /fission \
    && tar -xzf /tmp/fission.tar.gz -C /fission --strip-components=1 \
    && rm /tmp/fission.tar.gz

USER decompiler_user
WORKDIR /home/decompiler_user
# Function-ID signature packs (hash-checked against the release's resources.lock)
RUN /fission/bin/fission-install-resources
COPY decompile_fission.py .

COPY entrypoint.sh .
COPY runner_generic.py .

RUN python3 decompile_fission.py --version
ENTRYPOINT [ "./entrypoint.sh", "decompile_fission.py" ]
