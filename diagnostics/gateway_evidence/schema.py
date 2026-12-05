"""Standard JSON Schema validation, offline references only; never a control gate."""
import warnings
from .wire import digest, token

VERSION='cd1-schema/1'
DIALECTS={
 'http://json-schema.org/draft-07/schema#':'Draft7Validator',
 'https://json-schema.org/draft/2020-12/schema':'Draft202012Validator',
 'https://json-schema.org/draft/2019-09/schema':'Draft201909Validator',
}
ANNOTATIONS={'$schema','$id','$anchor','$comment','title','description','default','examples','readOnly','writeOnly','deprecated',
             'definitions','$defs','contentEncoding','contentMediaType','contentSchema'}
MAPS={'properties','patternProperties','definitions','$defs','dependentSchemas'}
SINGLES={'additionalProperties','additionalItems','contains','propertyNames','not','if','then','else','unevaluatedProperties','unevaluatedItems','contentSchema'}
LISTS={'allOf','anyOf','oneOf','prefixItems'}


def validate(instance,schema):
    r={'validator_version':VERSION,'schema_sha256':digest(schema),'status':'unknown','issues':[],
       'network_reference_resolution':False,'format_semantics':'annotation_only'}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',DeprecationWarning)
            import jsonschema
            from jsonschema import RefResolver
    except ImportError:
        r['issues'].append({'rule_id':'schema_validator_unavailable'});return r
    if type(schema) not in (dict,bool):r['status']='invalid';r['issues'].append({'rule_id':'schema_not_object_or_boolean'});return r
    dialect=schema.get('$schema','http://json-schema.org/draft-07/schema#') if isinstance(schema,dict) else 'http://json-schema.org/draft-07/schema#'
    if not isinstance(dialect,str) or dialect not in DIALECTS:
        r['issues'].append({'rule_id':'schema_dialect_not_supported'});return r
    validator=getattr(jsonschema,DIALECTS[dialect],None)
    if validator is None:r['issues'].append({'rule_id':'schema_dialect_not_available'});return r
    r['dialect']=dialect
    pending=[schema];visited=0
    while pending:
        current=pending.pop();visited+=1
        if visited>10000:r['issues'].append({'rule_id':'schema_analysis_budget'});return r
        if isinstance(current,bool):continue
        if not isinstance(current,dict):continue  # check_schema reports malformed children.
        unknown=set(current)-(set(validator.VALIDATORS)|ANNOTATIONS)
        if unknown:
            r['issues'].append({'rule_id':'schema_keyword_not_supported','keyword_hashes':[digest(k) for k in sorted(unknown)]});return r
        for k,v in current.items():
            if k in ('$ref','$dynamicRef','$recursiveRef') and (not isinstance(v,str) or not v.startswith('#')):
                r['issues'].append({'rule_id':'external_schema_reference_not_supported'});return r
            if k in MAPS and isinstance(v,dict):pending.extend(v.values())
            elif k in SINGLES:pending.append(v)
            elif k in LISTS and isinstance(v,list):pending.extend(v)
            elif k=='items':pending.extend(v if isinstance(v,list) else [v])
            elif k=='dependencies' and isinstance(v,dict):pending.extend(x for x in v.values() if isinstance(x,(dict,bool)))
    try:validator.check_schema(schema)
    except jsonschema.exceptions.SchemaError:
        r['status']='invalid';r['issues'].append({'rule_id':'invalid_schema_document'});return r
    def no_remote(_):raise ValueError('external_reference_disabled')
    try:
        resolver=RefResolver.from_schema(schema if isinstance(schema,dict) else {},handlers={scheme:no_remote for scheme in ('http','https','file','ftp','data')})
        errors=[]
        for error in validator(schema,resolver=resolver).iter_errors(instance):
            errors.append({'rule_id':'schema_constraint_failed','keyword':token(error.validator),
                           'schema_path_sha256':digest(list(error.absolute_schema_path)),
                           'instance_path_sha256':digest(list(error.absolute_path))})
            if len(errors)>=64:break
        r['issues']=errors;r['status']='invalid' if errors else 'valid'
    except (ValueError,TypeError,RecursionError,jsonschema.exceptions.RefResolutionError):
        r['issues'].append({'rule_id':'schema_reference_or_evaluation_unavailable'})
    return r
