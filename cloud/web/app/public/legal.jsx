"use client";
import Link from "next/link";
import {usePublicLocale} from "./site-chrome.jsx";

// Public information reflects the Android Cloud client and server behavior.
// Keep ES/EN sections in sync when data flows or retention rules change.
const docs={
 es:{
  terms:{
   label:"Información legal",
   title:"Términos y condiciones de uso de SP-DECODE",
   intro:"Última actualización: 10 de noviembre de 2026. Estas condiciones regulan el uso de SP-DECODE y sus funciones disponibles.",
   notice:"SP-DECODE · Ghost Developer · Ghost Nexora Studio (identidad pública del proyecto). Contacto: soporte@spdecode.xyz. Estas condiciones respetan los derechos irrenunciables de las personas usuarias conforme a la legislación aplicable.",
   sections:[
    ["1. Servicio","SP-DECODE es una aplicación Android para interpretar archivos, textos y catálogos de configuración de distintas aplicaciones VPN mediante funciones locales de almacenamiento y un servicio de procesamiento Cloud. SP-DECODE no establece conexiones VPN ni proporciona por sí mismo acceso a Internet, cuentas o servidores de terceros."],
    ["2. Uso autorizado","Utiliza únicamente archivos, configuraciones, enlaces y credenciales propios o que estés autorizado a procesar. No utilices SP-DECODE para obtener acceso no autorizado, vulnerar derechos de terceros o incumplir la legislación aplicable. La posibilidad técnica de interpretar un formato no constituye una autorización para acceder a información ajena."],
    ["3. Envío de configuraciones","Al solicitar una operación Cloud se envía por HTTPS el archivo o texto seleccionado a SP-DECODE para procesarlo. Según el formato, puedes introducir una contraseña, un valor HWID propio de la configuración o seleccionar una identidad criptográfica NPV. Los resultados pueden contener hosts, usuarios, contraseñas, tokens y otros datos confidenciales: revísalos antes de copiarlos, exportarlos o compartirlos."],
    ["4. HWID y claves NPV","Un HWID solicitado para abrir una configuración es un dato del formato definido por la aplicación VPN; SP-DECODE no lee el IMEI, Android ID ni el número de serie del teléfono para obtenerlo. Para archivos NPV protegidos por destinatario, puedes gestionar identidades localmente y autorizar expresamente el envío de la identidad elegida, incluido el material de clave privada cuando corresponda, para que el servidor intente descifrar el archivo. Debes proteger y no divulgar tus claves privadas."],
    ["5. Catálogos y proveedores externos","Las funciones Server VPN y determinadas importaciones remotas dependen de servicios de otras aplicaciones o proveedores. Una referencia proporcionada para una importación puede enviarse al proveedor correspondiente mediante el servidor de SP-DECODE. Los nombres e iconos de terceros identifican formatos o servicios y no indican patrocinio, colaboración o carácter oficial."],
    ["6. Compatibilidad y disponibilidad","La compatibilidad depende del formato, la versión, las credenciales necesarias y la disponibilidad de sistemas propios y externos. Algunos archivos pueden requerir contraseña o clave privada, ser incompatibles o estar dañados. El servicio puede interrumpirse por mantenimiento, límites de seguridad, problemas de conexión o cambios de un proveedor."],
    ["7. Seguridad y uso indebido","SP-DECODE utiliza comprobaciones de integridad, sesiones temporales y límites de solicitudes para proteger su infraestructura. Se puede restringir el acceso ante ataques, uso automatizado abusivo o incumplimientos de estas condiciones. No intentes eludir controles de seguridad ni utilizar el servicio para perjudicar a terceros."],
    ["8. Historial y exportaciones","Los resultados guardados en el historial permanecen cifrados en el almacenamiento privado de Android y pueden eliminarse desde la aplicación. Al exportar o compartir un resultado fuera de SP-DECODE, la copia queda sometida a las medidas de seguridad y permisos del destino elegido. Eliminar el historial local no elimina copias que ya hayas compartido."],
    ["9. Consentimiento y cambios","Antes de utilizar las funciones Cloud se solicita aceptar los términos y la política de privacidad. Puedes revisar los documentos y retirar la aceptación desde Ajustes; al hacerlo se bloquean nuevas solicitudes Cloud, sin eliminar automáticamente el historial local. Los cambios sustanciales se comunicarán y requerirán nueva aceptación cuando corresponda."],
    ["10. Responsabilidad y derechos","Debes contar con autorización para procesar tus datos y verificar la exactitud y el uso posterior de los resultados. SP-DECODE no garantiza la compatibilidad de todos los formatos ni el funcionamiento de configuraciones en aplicaciones ajenas. Nada de lo dispuesto aquí restringe garantías, recursos o responsabilidades que no puedan excluirse legalmente."],
    ["11. Contacto","Para incidencias técnicas, consultas sobre el servicio o solicitudes relacionadas con estas condiciones, escribe a soporte@spdecode.xyz. No envíes contraseñas, claves privadas o archivos con datos confidenciales en mensajes de soporte."],
    ["12. Cuenta y compras", "Iniciar sesión con Google es opcional para las funciones gratuitas. Se requiere una cuenta para comprar y consultar pedidos. El nombre visible y el usuario único son campos distintos. Los precios comerciales por producto y moneda son comunes a los métodos de pago; los impuestos aplicables y el total se presentan antes de confirmar el pago. Tu banco puede aplicar conversión de divisas. La entrega depende de una confirmación verificable del proveedor, no del retorno del navegador."],
    ["13. Licencias y acceso API", "La licencia Offline y la API Key son productos independientes. La licencia personal Offline de pago único cubre hasta tres dispositivos y requiere una aplicación compatible con activación. El acceso API se limita a una IP pública y a la cuota y vigencia del plan adquirido. Las claves se muestran una sola vez. Los reembolsos y contracargos pueden impedir nuevas activaciones o revocar el acceso API; una autorización Offline permanente ya almacenada en un dispositivo desconectado no puede revocarse de inmediato. Las solicitudes de reembolso se revisan conforme a la compra y a los derechos legales aplicables. No se excluyen derechos irrenunciables." ]
   ]
  },
  privacy:{
   label:"Privacidad",
   title:"Política de privacidad de SP-DECODE",
   intro:"Última actualización: 10 de noviembre de 2026. Conoce qué datos utiliza SP-DECODE para procesar configuraciones y cómo se protegen.",
   notice:"Responsable operativo e identidad pública: Ghost Developer · Ghost Nexora Studio, proyecto SP-DECODE. Contacto para privacidad y ejercicio de derechos: soporte@spdecode.xyz. Las solicitudes se atienden conforme a los derechos y plazos establecidos por la legislación aplicable.",
   sections:[
    ["Qué datos eliges enviar","SP-DECODE recibe el archivo VPN o texto que seleccionas al solicitar un descifrado Cloud. Algunos formatos requieren una contraseña, un HWID de configuración o una identidad criptográfica que proporcionas voluntariamente. Una configuración puede contener servidores, direcciones, nombres de usuario, contraseñas, tokens y otros datos introducidos por quien la creó. SP-DECODE no selecciona ni sube automáticamente tus documentos personales."],
    ["Permisos e información del teléfono","El manifiesto principal de Android solicita acceso a Internet para comunicarse con SP Cloud y el permiso biométrico (USE_BIOMETRIC) solo para proteger localmente tu cuenta en el dispositivo: la verificación biométrica la realiza Android, SP-DECODE no recibe ni almacena tus datos biométricos. La selección o recepción de archivos utiliza las funciones de apertura y compartición de Android. SP-DECODE no solicita permisos de ubicación, contactos, cámara, micrófono, SMS ni registro de llamadas. No obtiene directamente el IMEI, número de serie o Android ID para descifrar configuraciones ni solicita acceso general a los archivos del dispositivo."],
    ["Qué significa HWID","En algunos formatos VPN, HWID es un valor establecido o generado en el contexto de la aplicación que creó o protegió la configuración. Puede utilizarse para vincular un perfil a un destinatario. El HWID que introduces en SP-DECODE se utiliza exclusivamente para intentar abrir ese formato: no es un identificador de hardware que SP-DECODE lea automáticamente del teléfono, como el IMEI, el número de serie o Android ID."],
    ["Identidades y claves de NPV Tunnel","Si eliges generar una identidad NPV, la API crea un par de claves P-256 y lo devuelve a la aplicación; el servicio no mantiene un registro persistente de ese par generado. Puedes guardar o importar identidades en almacenamiento privado cifrado de Android. La función de usar identidades está desactivada inicialmente y requiere tu decisión. Cuando seleccionas una identidad para descifrar un archivo protegido, la aplicación puede enviar al servidor el material correspondiente, incluida una clave privada o un secreto compartido, únicamente para esa operación. No incluyas claves privadas en mensajes de soporte ni las compartas con personas no autorizadas."],
    ["Finalidades del procesamiento","El servicio utiliza los archivos y datos facilitados para interpretar configuraciones, responder al resultado solicitado y, cuando lo pides, consultar catálogos o referencias de proveedores compatibles. Los datos técnicos de solicitudes también permiten autenticar la aplicación, limitar abusos, detectar fallos y mantener el servicio operativo. No utilizamos el contenido descifrado para elaborar perfiles de personas."],
    ["Transmisión y conservación del contenido","Las operaciones Cloud utilizan HTTPS hacia la infraestructura de SP-DECODE. Los archivos, textos, contraseñas y claves necesarios se procesan de forma transitoria para responder a la operación; el servidor no crea un historial persistente de archivos enviados ni de resultados descifrados. Los componentes operativos y la infraestructura de red pueden tratar metadatos técnicos de conexión por razones de funcionamiento y seguridad. El transporte HTTPS no significa que el contenido permanezca cifrado de extremo a extremo frente al motor que debe procesarlo."],
    ["Historial y almacenamiento local","Si guardas resultados, el historial queda en el almacenamiento privado del dispositivo, cifrado con AES-256-GCM y Android Keystore. La cuenta comercial no sincroniza ni crea una copia de tu historial de configuraciones en SP Cloud. Puedes borrar elementos o todo el historial. La retención configurable es sin caducidad automática o de 7, 30, 90 o 365 días; los favoritos se excluyen de la eliminación automática por antigüedad. Los archivos que exportes o compartas fuera de la aplicación ya no estarán protegidos por su historial cifrado."],
    ["Seguridad y Google Play Integrity","Para autorizar determinadas solicitudes se emplean desafíos, sesiones de corta duración y Google Play Integrity, que permite verificar la integridad y legitimidad de la aplicación a través de servicios de Google. SP-DECODE procesa el resultado de esa comprobación y no necesita consultar por sí mismo el IMEI, los contactos o la ubicación del teléfono. También utiliza datos técnicos de conexión, incluida la dirección IP convertida en un identificador hash para aplicar límites y reducir abusos."],
    ["Diagnósticos y estadísticas","El servidor conserva métricas operativas agregadas sobre servicios, formatos, tiempos de respuesta y resultados. Algunos errores generan incidentes técnicos limitados y también puedes enviar un reporte desde la aplicación; estos registros excluyen el archivo, su contenido, contraseñas, claves y URLs privadas. Los incidentes, reportes y contadores operativos del sistema tienen una retención máxima configurada de 8 días. Tras aceptar el servicio Cloud, la aplicación puede enviar hasta una vez al día un código aleatorio de instalación, almacenado cifrado en el dispositivo, para calcular instalaciones activas aproximadas. El servidor no conserva ese código original: agrega una versión derivada con HMAC en recuentos HyperLogLog de hasta 32 días. No utiliza IMEI ni Android ID para ese recuento."],
    ["Catálogos, novedades y sincronización","La aplicación consulta versiones, novedades y metadatos de Server VPN a la infraestructura de SP-DECODE. La actualización manual está disponible; si activas la sincronización opcional, Android puede comprobar versiones en segundo plano aproximadamente cada 24 horas, sujeto a sus restricciones. La vigilancia de cambios mientras la aplicación está abierta utiliza HTTPS. Esas comprobaciones no requieren enviar el contenido de tus archivos ni tus contraseñas."],
    ["Notificaciones opcionales","Al activar avisos, Android consulta mensajes del servicio en segundo plano (como mínimo cada 15 minutos, sujeto al sistema). Si la compilación tiene Firebase configurado, Google Firebase Cloud Messaging utiliza un identificador de instalación y un token para enviar una señal de aviso; el texto se obtiene después del servidor autenticado. No se envían archivos ni contraseñas a Firebase. Puedes desactivar los avisos y el permiso en Ajustes."],
    ["Proveedores externos","Al solicitar ciertas importaciones por referencia o catálogos de otras aplicaciones, el servidor puede consultar los servicios autorizados de los proveedores correspondientes. Esas solicitudes pueden transmitir la referencia proporcionada o recibir datos del catálogo, según la integración. Los sistemas externos están sujetos a las prácticas de sus propios operadores. Las verificaciones de integridad utilizan los servicios de Google; el alojamiento y procesamiento Cloud se realizan en la infraestructura contratada por SP-DECODE."],
    ["Sitio web público y panel administrativo","La web pública utiliza almacenamiento local del navegador para recordar el idioma elegido. El panel administrativo, de acceso restringido, usa una cookie técnica de sesión segura para autenticación, con vencimiento configurado de 30 minutos. Al acceder a la web o API, la infraestructura puede procesar datos técnicos de conexión necesarios para responder y proteger el servicio."],
    ["Consentimiento, control y solicitudes","Antes de la primera operación Cloud se solicita aceptación de estos documentos. Puedes consultarlos nuevamente y retirar el consentimiento desde Ajustes; ello bloquea futuras solicitudes y elimina el identificador estadístico local, pero no borra automáticamente el historial que conservas en tu dispositivo. Puedes solicitar información y ejercer, cuando corresponda, tus derechos de acceso, rectificación, cancelación u oposición mediante soporte@spdecode.xyz. Podría solicitarse información mínima para verificar que la petición corresponde a su titular. El historial local se gestiona desde la aplicación."],
    ["Cuenta Google y pedidos", "Si decides iniciar sesión, Google proporciona un identificador de cuenta, correo verificado, nombre y foto cuando esté disponible. Usamos cookies técnicas seguras para mantener la sesión. Guardamos el perfil, usuario único, pedidos, estado del pago y permisos adquiridos en una base de datos persistente. Los proveedores Stripe, PayPal o Mercado Pago procesan el pago en sus propios servicios; SP-DECODE no almacena números de tarjeta. Apple Pay, Google Pay, Link y métodos locales pueden estar disponibles mediante el proveedor según la compra. No enviamos configuraciones VPN ni resultados descifrados a las pasarelas."],
    ["Gestionar o eliminar la cuenta", "Desde Mi cuenta puedes descargar tus datos, editar tu perfil, cerrar sesión y solicitar la eliminación de la cuenta mediante Google. La eliminación revoca el acceso API y elimina el perfil y la identidad de acceso. Se conservan referencias de pedidos y registros necesarios para obligaciones contables, reembolsos o prevención de fraude durante el periodo legal aplicable. El historial de configuraciones permanece en tu dispositivo y se elimina desde Android. Contacta con soporte@spdecode.xyz para solicitudes relacionadas con comprobantes o licencias."],
    ["Protección, menores y cambios","SP-DECODE no está dirigida específicamente a niños. Los datos locales se protegen mediante almacenamiento privado y cifrado, pero no puede garantizarse confidencialidad frente a un dispositivo comprometido ni respecto de copias que compartas. Se actualizará esta política cuando cambien sustancialmente las prácticas de tratamiento y se solicitará nueva aceptación cuando sea necesario."]
   ]
  },
  support:{
   label:"Soporte",
   title:"Soporte técnico de SP-DECODE",
   intro:"Ayuda para importar configuraciones, interpretar errores, administrar el historial y utilizar las funciones Cloud.",
   notice:"Contacto oficial: soporte@spdecode.xyz. Por tu seguridad, nunca envíes claves privadas, contraseñas, tokens, archivos de configuración completos ni resultados con credenciales en una solicitud de soporte.",
   sections:[
    ["Archivos y textos","Abre SP-DECODE y selecciona el archivo o pega el texto que deseas interpretar. Solo se procesa el contenido que eliges enviar. Si un formato no aparece o falla, comprueba la extensión y la versión de la aplicación que generó la configuración."],
    ["Contraseña y HWID","Algunos archivos protegidos requieren una contraseña o un HWID específico de la configuración. Este HWID no se extrae del IMEI, Android ID ni del número de serie del teléfono por SP-DECODE. Si introduces una contraseña incorrecta, vuelve a importar el archivo para reintentar el proceso."],
    ["Archivos NPV protegidos","Los archivos NPV asociados a un destinatario pueden requerir una clave privada compatible. En Ajustes puedes gestionar tus identidades NPV y activar su uso cuando corresponda. La clave pública sola no permite abrir un archivo protegido para otro destinatario; no compartas la clave privada con soporte ni con desconocidos."],
    ["Errores de compatibilidad","Los avisos de formato, versión o método no compatibles significan que esa variante no se puede procesar correctamente. Los errores de autenticación pueden indicar una contraseña incorrecta o una protección distinta. Un archivo dañado también puede impedir el descifrado; no es necesario enviar el archivo privado para consultar un error."],
    ["Conexión y disponibilidad","SP-DECODE Cloud requiere una conexión a Internet. Verifica la conectividad y actualiza la aplicación desde el canal oficial disponible. Algunos servicios pueden quedar temporalmente inaccesibles por mantenimiento, límites de seguridad o problemas del proveedor VPN."],
    ["Catálogo Server VPN y novedades","Desde la aplicación puedes actualizar manualmente el catálogo y consultar las novedades. Si habilitaste la sincronización opcional, también se revisarán versiones con las restricciones de Android. La aplicación únicamente descargará el contenido nuevo cuando corresponda."],
    ["Historial y exportación","Puedes consultar, marcar como favoritos o borrar resultados guardados. El historial se almacena cifrado en tu dispositivo; también puedes configurar su conservación. Si exportas un resultado JSON, revisa si contiene información confidencial antes de compartirlo."],
    ["Privacidad y consentimiento","Consulta la política de privacidad y los términos desde la web o Ajustes. Puedes retirar la aceptación del servicio Cloud desde Ajustes; el historial local no se elimina automáticamente. Para solicitar información sobre datos personales, escribe a soporte@spdecode.xyz."],
    ["Reportar un problema","Puedes utilizar la opción Reportar error cuando se muestre en la aplicación. Para atención por correo, incluye la versión de SP-DECODE, la extensión o el nombre del proveedor y el código del error, sin adjuntar el archivo. Puedes aportar el modelo de Android voluntariamente, pero no es necesario facilitar datos identificativos del teléfono."],
    ["Contacto","Escribe a soporte@spdecode.xyz para consultas técnicas y sobre el servicio. SP-DECODE no proporciona soporte oficial de las aplicaciones VPN de terceros y no solicita tus credenciales privadas."]
   ]
  }
 },
 en:{
  terms:{
   label:"Legal information",
   title:"SP-DECODE Terms and Conditions of Use",
   intro:"Last updated: November 10, 2026. These terms govern SP-DECODE and the features currently available.",
   notice:"SP-DECODE · Ghost Developer · Ghost Nexora Studio (public project identity). Contact: soporte@spdecode.xyz. These terms preserve users' non-waivable rights under applicable law.",
   sections:[
    ["1. Service","SP-DECODE is an Android app for interpreting VPN application configuration files, text and catalogs through local storage features and a Cloud processing service. SP-DECODE does not establish VPN connections or itself provide Internet access, accounts or third-party servers."],
    ["2. Authorized use","Only use files, configurations, links and credentials you own or are authorized to process. Do not use SP-DECODE for unauthorized access, violation of third-party rights or unlawful activity. Technical ability to interpret a format is not permission to access another person's information."],
    ["3. Configuration processing","When you request a Cloud operation, the selected file or text is transmitted to SP-DECODE over HTTPS for processing. Depending on the format, you may enter a password, a configuration-specific HWID or choose an NPV cryptographic identity. Results may contain hosts, usernames, passwords, tokens and other confidential data; review them before copying, exporting or sharing."],
    ["4. HWID and NPV keys","An HWID required to open a configuration is a format-specific value defined by the VPN app; SP-DECODE does not read the phone's IMEI, Android ID or serial number to obtain it. For recipient-protected NPV files, you can manage identities locally and expressly authorize sending the selected identity, including private-key material when applicable, so the server can attempt to decode the file. Protect your private keys and do not disclose them."],
    ["5. Catalogs and external providers","Server VPN features and certain remote imports depend on services operated by other apps or providers. A reference submitted for a remote import may be sent to the relevant provider through the SP-DECODE server. Third-party names and icons identify formats or services and do not imply sponsorship, partnership or official status."],
    ["6. Compatibility and availability","Compatibility depends on format, version, required credentials and the availability of internal and external systems. Files can require a password or private key, be incompatible or be corrupted. Service may be interrupted by maintenance, security limits, connectivity problems or changes by a provider."],
    ["7. Security and misuse","SP-DECODE uses integrity checks, short-lived sessions and request limits to protect infrastructure. Access may be restricted for attacks, abusive automation or violations of these terms. Do not bypass security controls or use the service to harm others."],
    ["8. History and exports","Results stored in history remain encrypted in Android private storage and may be deleted in the app. When you export or share results outside SP-DECODE, those copies are governed by the destination's security measures and permissions. Deleting local history does not delete copies already shared."],
    ["9. Consent and changes","Before using Cloud features, users are asked to accept these terms and the privacy policy. You may review the documents and withdraw acceptance in Settings; this prevents new Cloud requests without automatically erasing local history. Material changes will be communicated and renewed acceptance requested where appropriate."],
    ["10. Responsibility and rights","You must be authorized to process the data and verify the accuracy and later use of results. SP-DECODE does not guarantee all formats are compatible or that configurations work in third-party apps. Nothing in these terms limits consumer rights, remedies or liability that cannot legally be excluded."],
    ["11. Contact","For technical issues, service questions or inquiries about these terms, contact soporte@spdecode.xyz. Never send passwords, private keys or files with confidential data in support messages."],
    ["12. Accounts and purchases", "Google sign-in is optional for free features. An account is required for purchases and order history. Display names and unique usernames are separate fields. Product prices are the same per currency across payment methods; applicable taxes and the final total are shown before payment. Your bank may charge currency conversion fees. Delivery requires verified provider confirmation, not a browser return."],
    ["13. Licenses and API access", "Offline licenses and API keys are separate products. A personal one-time Offline license covers up to three devices and requires an activation-compatible application. API access is bound to one public IP and the quota and duration of the purchased plan. Keys are shown once. Refunds or disputes may prevent future activations or revoke API access. A permanent Offline authorization already stored on a disconnected device cannot be revoked immediately. Refund requests are reviewed according to the purchase and applicable consumer rights; statutory rights are not excluded."]
   ]
  },
  privacy:{
   label:"Privacy",
   title:"SP-DECODE Privacy Policy",
   intro:"Last updated: November 10, 2026. Learn which data SP-DECODE uses to process configurations and how it is protected.",
   notice:"Service operator and public identity: Ghost Developer · Ghost Nexora Studio, SP-DECODE project. Privacy contact and rights requests: soporte@spdecode.xyz. Requests are handled according to rights and deadlines established by applicable law.",
   sections:[
    ["Files and text you choose to send","SP-DECODE receives the VPN file or text you select when requesting Cloud decoding. Some formats require a password, configuration HWID or cryptographic identity that you choose to provide. A configuration may contain servers, addresses, usernames, passwords, tokens and other data entered by its author. SP-DECODE does not automatically select or upload your personal documents."],
    ["Permissions and phone information","The main Android manifest requests Internet access to communicate with SP Cloud and the biometric permission (USE_BIOMETRIC) solely to protect your account locally on the device: biometric verification is performed by Android, and SP-DECODE does not receive or store your biometric data. File selection or sharing uses Android's document and sharing features. SP-DECODE does not request location, contacts, camera, microphone, SMS or call-log permissions. It does not directly obtain IMEI, serial number or Android ID for decoding and does not request broad access to device files."],
    ["What HWID means","In some VPN formats, HWID is a value defined or generated in the context of the app that created or protected the configuration. It may bind a profile to an intended recipient. Any HWID entered into SP-DECODE is used solely to attempt decoding that format; it is not a hardware identifier SP-DECODE automatically reads from the phone, such as IMEI, serial number or Android ID."],
    ["NPV Tunnel identities and keys","If you choose to generate an NPV identity, the API creates a P-256 keypair and returns it to the app; the service does not keep a persistent record of that generated pair. You can save or import identities in encrypted Android private storage. Identity use is disabled by default and requires your choice. When you select an identity to decode a recipient-protected file, the app may transmit the corresponding material to the server, including a private key or shared secret, solely for that operation. Never send private keys to support or share them with unauthorized people."],
    ["Processing purposes","The service uses submitted files and information to interpret configurations, return the requested result and, when requested, query supported provider catalogs or references. Technical request data is also used to authenticate the app, restrict abuse, detect failures and keep the service operational. We do not use decoded contents to profile people."],
    ["Transmission and content retention","Cloud operations use HTTPS to SP-DECODE infrastructure. Files, text, passwords and keys needed for decoding are processed transiently to answer the request; the server does not create a persistent history of uploaded files or decoded results. Operational components and network infrastructure may process connection metadata to deliver and protect the service. HTTPS transport does not mean content remains end-to-end encrypted against the processing engine that needs to read it."],
    ["History and local storage","Saved results remain in private storage on the device, encrypted using AES-256-GCM and Android Keystore. The commercial account does not synchronize or create a Cloud backup of your configuration history. You can delete individual entries or all history. Retention settings offer no automatic expiration or 7, 30, 90 or 365 days; favorites are excluded from age-based cleanup. Files you export or share outside the app are no longer protected by encrypted history storage."],
    ["Security and Google Play Integrity","To authorize certain requests, the service uses challenges, short-lived sessions and Google Play Integrity, which allows legitimacy and integrity checks through Google services. SP-DECODE processes the verification result without needing to directly read your IMEI, contacts or location. Technical connection data, including an IP-derived hash identifier, is also used to apply limits and prevent abuse."],
    ["Diagnostics and statistics","The server keeps aggregated operational metrics on services, formats, response times and results. Some failures generate limited technical incidents; you can also submit a report in the app. These entries exclude uploaded files, decoded contents, passwords, keys and private URLs. Incidents, reports and operational counters have a configured maximum retention of 8 days. After accepting Cloud service, the app may send a random locally encrypted installation code no more than once per day to estimate active installations. The server does not retain this original code; it adds an HMAC-derived value to approximate HyperLogLog counts retained for up to 32 days. IMEI and Android ID are not used for these counts."],
    ["Catalogs, news and synchronization","The app queries versions, news and Server VPN metadata from SP-DECODE infrastructure. Manual updates are available; if you enable optional synchronization, Android may check versions in the background about every 24 hours, subject to system constraints. Change checks while the app is visible use HTTPS. These checks do not require uploading your files or passwords."],
    ["Optional notifications","When you enable notices, Android checks service messages in the background (at least 15 minutes between periodic checks, subject to system delays). Builds configured with Firebase use a Firebase installation identifier and messaging token for a wake-up hint; notice text is then fetched from the authenticated server. Files and passwords are not sent to Firebase. Disable notices or revoke permission in Settings."],
    ["External providers","When you request certain reference-based imports or catalogs from other apps, the server may contact authorized provider services. Those requests may transmit the submitted reference or retrieve catalog data, depending on the integration. External systems follow their operators' practices. Integrity checks use Google services; Cloud hosting and processing run on infrastructure contracted by SP-DECODE."],
    ["Public website and admin panel","The public website uses browser local storage to remember the selected language. The restricted admin panel uses a secure technical session cookie for authentication, configured to expire after 30 minutes. When accessing the website or API, infrastructure may process technical connection data required to respond and protect the service."],
    ["Consent, controls and requests","You must accept these documents before your first Cloud operation. You can review them again and withdraw consent in Settings; this blocks future requests and removes the locally stored statistical installation identifier, but does not automatically erase history kept on your device. You may request information and, where applicable, exercise rights of access, rectification, cancellation or objection at soporte@spdecode.xyz. Minimal information may be requested to verify a requester's entitlement. Local history is managed in the app."],
    ["Protection, children and changes","SP-DECODE is not specifically directed to children. Local data is protected by private storage and encryption, but confidentiality cannot be guaranteed on a compromised device or for copies you share. This policy will be updated when data processing practices materially change and renewed acceptance will be requested when required."],
    ["Google accounts and purchases", "When you choose to sign in, Google provides an account identifier, verified email, name and available profile picture. Secure technical cookies maintain your session. Your profile, unique username, orders, payment status and entitlements are stored in a persistent database. Stripe, PayPal or Mercado Pago process payments on their services; SP-DECODE does not store card numbers. Apple Pay, Google Pay, Link and local methods may be available through the provider. VPN configurations and decoded results are not sent to payment providers."],
    ["Account management and deletion", "My account lets you download your data, edit your profile, sign out and request account deletion through Google. Deletion revokes API access and removes the profile and sign-in identity. Order references and records needed for accounting, refunds or fraud prevention are retained for the legally applicable period. Configuration history stays on your device and is removed through Android. Contact soporte@spdecode.xyz for receipt or license requests."]
   ]
  },
  support:{
   label:"Support",
   title:"SP-DECODE Technical Support",
   intro:"Help with importing configurations, understanding errors, managing history and using Cloud features.",
   notice:"Official contact: soporte@spdecode.xyz. For your security, never send private keys, passwords, tokens, complete configuration files or results containing credentials in support requests.",
   sections:[
    ["Files and text","Open SP-DECODE and choose the file or paste the text you want to interpret. Only content you choose is submitted for processing. If a format is missing or fails, check the extension and the version of the app that created it."],
    ["Password and HWID","Some protected files require a password or configuration-specific HWID. SP-DECODE does not extract this HWID from your phone's IMEI, Android ID or serial number. If you enter an incorrect password, import the file again to retry."],
    ["Protected NPV files","NPV files bound to a recipient may require a matching private key. In Settings you can manage your NPV identities and enable their use when appropriate. A public key alone cannot unlock a file intended for another recipient; never share your private key with support or strangers."],
    ["Compatibility errors","Unsupported format, version or method messages mean that variant cannot be processed correctly. Authentication errors may indicate an incorrect password or a different protection scheme. Corrupted files can also prevent decoding; there is no need to send your private file just to ask about an error."],
    ["Connection and availability","SP-DECODE Cloud requires an Internet connection. Check connectivity and update the app through its available official distribution channel. Some services may be temporarily unavailable because of maintenance, security limits or issues affecting the VPN provider."],
    ["Server VPN catalog and news","You can manually update the catalog and read news in the app. If optional synchronization is enabled, versions may also be checked subject to Android restrictions. The app downloads updated content only when appropriate."],
    ["History and exports","You can view, favorite or delete saved results. History is encrypted on your device, and you can configure retention. Before exporting a JSON result, check whether it contains confidential information."],
    ["Privacy and consent","Read the privacy policy and terms on this website or in Settings. You may withdraw Cloud acceptance through Settings; local history is not automatically deleted. For personal data questions, write to soporte@spdecode.xyz."],
    ["Reporting a problem","Use the Report Error action when it is available in the app. For email support, include your SP-DECODE version, file extension or provider name, and error code, without attaching the file. You may voluntarily provide your Android model, but you do not need to share device identifiers."],
    ["Contact","Email soporte@spdecode.xyz for technical and service questions. SP-DECODE does not provide official support for third-party VPN apps and does not request your private credentials."]
   ]
  }
 }
};
export default function PublicLegal({kind}){
 const {lang}=usePublicLocale();
 const d=(docs[lang]||docs.es)[kind];
 const es=lang==="es";
 const sections=d.sections.map(([heading,body],index)=>({
  heading,body,id:"sp-legal-"+kind+"-"+(index+1),
  number:String(index+1).padStart(2,"0"),
 }));
 const pages=[
  {url:"/privacy",key:"privacy",name:es?"Privacidad":"Privacy"},
  {url:"/terms",key:"terms",name:es?"Términos de uso":"Terms of use"},
  {url:"/support",key:"support",name:es?"Soporte":"Support"},
 ];
 return <main id="main" className="sp-public-main">
  <article className="sp-container sp-legal" aria-labelledby="sp-legal-title">
   <nav className="sp-legal-breadcrumb" aria-label={es?"Ruta de navegación":"Breadcrumb"}>
    <Link href="/">SP-DECODE</Link><span aria-hidden="true">/</span><span aria-current="page">{d.label}</span>
   </nav>
   <header className="sp-legal-hero">
    <div className="sp-legal-hero-top">
     <span className="sp-kicker">{d.label}</span>
     <span className="sp-legal-edition">{es?"Documentación oficial":"Official documentation"} · ES / EN</span>
    </div>
    <h1 id="sp-legal-title">{d.title}</h1>
    <p className="sp-legal-lead">{d.intro}</p>
    <div className="sp-legal-hero-actions">
     <span className="sp-legal-count">{sections.length} {es?"apartados":"sections"}</span>
     <button type="button" className="sp-legal-print" onClick={()=>window.print()} aria-label={es?"Imprimir este documento":"Print this document"}>
      {es?"Imprimir / guardar PDF":"Print / save PDF"}
     </button>
    </div>
   </header>
   <nav className="sp-legal-doc-tabs" aria-label={es?"Documentos de SP-DECODE":"SP-DECODE documents"}>
    {pages.map(page=><Link key={page.key} href={page.url}
     className={page.key===kind?"sp-legal-doc-tab is-active":"sp-legal-doc-tab"}
     aria-current={page.key===kind?"page":undefined}>{page.name}</Link>)}
   </nav>
   <div className="sp-legal-layout">
    <aside className="sp-legal-sidebar" aria-label={es?"Índice del documento":"Table of contents"}>
     <div className="sp-legal-sidebar-title">{es?"En esta página":"On this page"}</div>
     <nav className="sp-legal-toc">
      {sections.map(section=><a href={"#"+section.id} key={section.id}>
       <span aria-hidden="true">{section.number}</span>{section.heading}
      </a>)}
     </nav>
    </aside>
    <div className="sp-legal-content">
     <div className="sp-legal-intro-note">
      <strong>{es?"Sobre este documento":"About this document"}</strong>
      <p>{es?"Información sobre el funcionamiento actual de SP-DECODE. Para dudas acerca del tratamiento de datos o del uso de la aplicación, utiliza el contacto oficial al final de esta página.":"Information about how SP-DECODE currently works. For questions about data handling or using the app, contact the official support address at the end of this page."}</p>
     </div>
     {sections.map(section=><section id={section.id} key={section.id} className="sp-legal-card" aria-labelledby={section.id+"-title"}>
      <div className="sp-legal-section-number" aria-hidden="true">{section.number}</div>
      <div><h2 id={section.id+"-title"}>{section.heading}</h2><p>{section.body}</p></div>
     </section>)}
     <section className="sp-legal-contact" aria-label={es?"Contacto":"Contact"}>
      <div>
       <strong>{es?"¿Necesitas ayuda o quieres consultar tus derechos?":"Need support or have a privacy question?"}</strong>
       <p>{es?"Utiliza nuestro correo oficial. No incluyas contraseñas, claves privadas ni archivos confidenciales.":"Use our official email. Do not include passwords, private keys or confidential files."}</p>
      </div>
      <a className="sp-support-email" href="mailto:soporte@spdecode.xyz">soporte@spdecode.xyz</a>
     </section>
     <div className="sp-legal-notice" role="note">{d.notice}</div>
     <div className="sp-legal-bottom"><a href="#sp-legal-title">{es?"Volver al inicio":"Back to top"}</a>
      <div className="sp-cta-links"><Link href="/privacy">{es?"Privacidad":"Privacy"}</Link><Link href="/terms">{es?"Términos":"Terms"}</Link><Link href="/support">{es?"Soporte":"Support"}</Link></div>
     </div>
    </div>
   </div>
  </article>
 </main>;
}
