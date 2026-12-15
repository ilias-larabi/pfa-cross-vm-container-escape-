package main

import rego.v1

deny contains msg if {
  some name
  svc := input.services[name]
  svc.privileged == true
  msg := sprintf("%s : privileged:true interdit (Module A)", [name])
}

# Exception documentee (Etape 42) : docker_proxy monte docker.sock mais passe par
# tecnativa/docker-socket-proxy avec POST=0 (API en lecture seule, verifie cote
# proxy service par service) - ce n'est pas le montage ":ro" qui protege le socket
# (un montage en lecture seule n'empeche pas de s'y connecter), c'est le filtrage du
# proxy. L'exception ne vaut que pour ce service et seulement si POST vaut 0 ; tout
# autre service montant docker.sock reste bloquant.
docker_proxy_exception(name) if {
  name == "docker_proxy"
  svc := input.services[name]
  to_number(sprintf("%v", [svc.environment.POST])) == 0
}

deny contains msg if {
  some name, i
  vol := input.services[name].volumes[i]
  contains(vol, "docker.sock")
  not docker_proxy_exception(name)
  msg := sprintf("%s : montage de docker.sock interdit (Etape 3)", [name])
}

deny contains msg if {
  some name, i
  port := input.services[name].ports[i]
  contains(sprintf("%v", [port]), "5432")
  msg := sprintf("%s : base de donnees publiee sur l'hote (B.4)", [name])
}

warn contains msg if {
  some name
  svc := input.services[name]
  not "ALL" in object.get(svc, "cap_drop", [])
  msg := sprintf("%s : cap_drop: [ALL] absent", [name])
}

warn contains msg if {
  some name
  svc := input.services[name]
  not "no-new-privileges:true" in object.get(svc, "security_opt", [])
  msg := sprintf("%s : no-new-privileges absent", [name])
}
